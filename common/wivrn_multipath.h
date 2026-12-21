// WiVRn native dynamic Wi-Fi + USB multipath transport.
//
// Header-only so scheduling, accounting and cache-bound logic can be compiled
// and tested without the Vulkan/OpenXR dependency tree.
//
// Design notes:
//   - Scheduling is earliest-arrival: the next shard goes on the path with the
//     lowest projected arrival time, estimated from estimated capacity,
//     outstanding bytes, measured delivery turnaround latency and jitter.
//   - Deterioration is reacted to immediately (capacity halved on the first
//     stall or the first excessive-jitter sample); recovery is gradual
//     (capacity rises by a bounded factor per sample, healing needs several
//     clean samples).
//   - Latency attribution needs no cross-host clock synchronisation: the
//     receiver only reports which frame it last completed on each path, and the
//     sender compares that against its own submission timestamp, yielding a
//     round-trip-like sample (downlink + receiver + feedback hop). Halving it
//     is an assumption, but the feedback hop is shared by both paths, so path
//     comparisons cancel it.
//   - Kernel acceptance is never treated as delivery: capacity is driven only
//     by receiver-reported delivered bytes.

#pragma once

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace wivrn::multipath
{

using clock = std::chrono::steady_clock;
using time_point = std::chrono::steady_clock::time_point;

inline constexpr size_t path_count = 2;

enum path_index : size_t
{
    primary = 0,
    secondary = 1,
};

enum class mode : uint8_t
{
    // Single link, exactly the pre-multipath behaviour.
    off = 0,
    // Dynamic earliest-arrival scheduling with deadline-aware duplication.
    adaptive = 1,
    // Experimental control: static alternating allocation, no adaptation.
    fixed_split = 2,
    // Experimental control: every shard on both paths.
    full_redundancy = 3,
};

inline std::string_view mode_name(mode m)
{
    switch (m)
    {
        case mode::off:
            return "off";
        case mode::adaptive:
            return "adaptive";
        case mode::fixed_split:
            return "fixed-split";
        case mode::full_redundancy:
            return "full-redundancy";
    }
    return "invalid";
}

inline mode mode_from_string(std::string_view s)
{
    if (s == "off" or s == "single" or s == "0")
        return mode::off;
    if (s == "adaptive" or s == "auto" or s == "1")
        return mode::adaptive;
    if (s == "fixed-split" or s == "fixed" or s == "2")
        return mode::fixed_split;
    if (s == "full-redundancy" or s == "redundant" or s == "3")
        return mode::full_redundancy;
    throw std::invalid_argument("unknown multipath mode: " + std::string(s));
}

// Fixed-capacity window of measured samples, so the log line can report real
// percentiles instead of another estimate, and a session lasting hours cannot
// grow an allocation. Newest samples overwrite oldest; percentiles are
// nearest-rank over the current window, which is what the offline analysis of
// the same lines computes, so the two agree.
class sample_window
{
  public:
    static constexpr size_t capacity = 512;

    struct stats
    {
        uint64_t count = 0;
        uint64_t p50 = 0;
        uint64_t p90 = 0;
        uint64_t p95 = 0;
        uint64_t p99 = 0;
        uint64_t max = 0;
    };

    void note(uint64_t value)
    {
        _values[_next % capacity] = value;
        ++_next;
    }

    void clear()
    {
        _next = 0;
    }

    stats percentile() const
    {
        stats s;
        const size_t n = std::min<uint64_t>(_next, capacity);
        s.count = n;
        if (n == 0)
            return s;
        std::array<uint64_t, capacity> sorted{};
        std::copy_n(_values.begin(), n, sorted.begin());
        std::sort(sorted.begin(), sorted.begin() + n);
        auto at = [&](double q) {
            const double rank = q * double(n - 1);
            return sorted[std::min(n - 1, std::max<uint64_t>(0, uint64_t(std::llround(rank))))];
        };
        s.p50 = at(0.50);
        s.p90 = at(0.90);
        s.p95 = at(0.95);
        s.p99 = at(0.99);
        s.max = sorted[n - 1];
        return s;
    }

  private:
    std::array<uint64_t, capacity> _values{};
    uint64_t _next = 0;
};

struct config
{
    wivrn::multipath::mode mode = wivrn::multipath::mode::adaptive;

    // Capacity seeds. Deliberately conservative: the estimate rises towards
    // the measured rate and falls fast, so a wrong seed is short lived.
    uint64_t initial_capacity_bps = 150'000'000;
    uint64_t min_capacity_bps = 1'000'000;
    uint64_t max_capacity_bps = 2'000'000'000;

    // Asymmetric adaptation: fall fast, rise gradually.
    double capacity_fall = 0.45;
    double capacity_rise = 0.10;

    // No delivery progress for this long while bytes are outstanding is a stall.
    uint64_t stall_us = 8'000;
    // Jitter at or above this marks a path degraded; recovery needs it below
    // half this value for several consecutive clean samples.
    uint64_t jitter_threshold_us = 4'000;
    // Weight applied to the jitter estimate in the arrival projection.
    double jitter_weight = 4.0;
    // Extra penalty for a degraded path so traffic diverts immediately.
    uint64_t degraded_penalty_us = 6'000;

    // Frame delivery target, measured from the first submission of the frame.
    uint64_t target_deadline_us = 8'000;
    // Duplicate a shard when it is projected to arrive later than
    // deadline - duplication_margin_us.
    uint64_t duplication_margin_us = 1'500;
    // Extra bytes per batch spent on duplication.
    uint64_t duplication_budget_bytes = 24'000;
    // Stop duplicating once the offered rate exceeds this share of the
    // aggregate estimated capacity (avoids congestion amplification).
    double duplication_congestion_limit = 0.60;
    // Shard 0 carries view information and the last shard carries frame
    // timing; duplicating both is cheap and keeps frames decodable.
    bool duplicate_control_shards = true;

    // Deadline-aware selective retransmission budget.
    bool retransmit_enabled = true;
    uint64_t retransmit_budget_bytes_per_s = 30'000'000;

    // Submission pacing. Receiver feedback credits delivered bytes, so a burst
    // sitting in the kernel and device queue is invisible to the projection:
    // UDP reports success for datagrams the driver then drops. Pacing charges
    // each submission against the path's own estimated drain rate and prices
    // the unpaid part as extra wire time, so a path that is already behind its
    // estimate loses work to the other one instead of absorbing the burst in a
    // socket buffer. The debt is capped, so a wrong estimate costs a bounded
    // amount of influence and cannot write a path off for ever.
    // Off by default: the matched 300 Mbps comparison (three interleaved pairs,
    // ab-pace-20261221T120243Z) showed the mechanism binding hard - up to 97k
    // shards per arm moved off a path, the egress allowance driven to its floor
    // by measured qdisc drops - while the receiver-visible gap count rose in all
    // three pairs (5774/7851/8673 -> 9712/12595/12572 shards) and USB egress
    // drops did not fall (167/74/10 -> 160/405/342). Only the secondary path's
    // queue is readable on this host, so the primary path is paced by the debt
    // term alone. Enable with WIVRN_MULTIPATH_PACING=1 to retune.
    bool pacing_enabled = false;
    // Granularity of the drain accounting; a burst bigger than the estimate
    // can carry in this window is debt.
    uint64_t pacing_window_us = 4'000;
    // Share of the capacity estimate the path is allowed to be fed at.
    uint64_t pacing_gain_pct = 90;
    // Largest debt worth charging, as wire time on the path itself.
    uint64_t pacing_max_debt_us = 20'000;

    // Measured egress-queue feedback. Receiver feedback cannot see the kernel
    // and device queue, and the host can read its own interface counters: the
    // bytes the driver has queued, and the datagrams it has dropped. Both are
    // fed in below, so the pacing allowance tracks the wire rather than only
    // the estimate of it. `..._TX_IFACES` overrides the interface names when
    // auto-detection is not wanted.
    bool queue_feedback_enabled = true;
    // A path seen dropping egress datagrams is fed this fraction of what it was
    // allowed; a clean sample adds this many percentage points back.
    double queue_drop_factor = 0.85;
    uint64_t queue_rise_pct = 2;
    uint64_t pacing_min_gain_pct = 25;
    std::string tx_ifaces;

    // Bounded store of recent shard payloads, used for pending flushes and
    // retransmissions.
    uint64_t shard_cache_bytes = 512 * 1024;
    uint64_t shard_cache_frames = 6;

    // Receiver feedback cadence.
    uint64_t feedback_interval_us = 25'000;

    // Periodic per-path state line, so a live session can be judged from the
    // logs alone. 0 disables it.
    uint64_t log_interval_ms = 1000;

    // Let the client spread its own uplink (tracking and friends) over the
    // healthier path.
    bool uplink_steering = true;
    // Only switch the uplink when the alternative stays this much better ...
    double uplink_switch_ratio = 0.98;
    // ... and only after it has been better for this many feedback intervals.
    uint32_t uplink_confirm_samples = 2;

    static config from_env()
    {
        config c;
        if (const char * v = std::getenv("WIVRN_MULTIPATH"))
            c.mode = mode_from_string(v);

        auto u64 = [](const char * name, uint64_t & out) {
            const char * v = std::getenv(name);
            if (not v)
                return;
            uint64_t parsed = 0;
            const char * end = nullptr;
            auto [ptr, ec] = std::from_chars(v, v + std::strlen(v), parsed);
            (void)ptr;
            end = ptr;
            if (ec != std::errc{} or *end != '\0')
                throw std::runtime_error(std::string("Invalid ") + name);
            out = parsed;
        };
        auto real = [](const char * name, double & out) {
            const char * v = std::getenv(name);
            if (not v)
                return;
            char * end = nullptr;
            double parsed = std::strtod(v, &end);
            if (end == v or *end != '\0' or not std::isfinite(parsed))
                throw std::runtime_error(std::string("Invalid ") + name);
            out = parsed;
        };

        const uint64_t default_initial = c.initial_capacity_bps;
        const uint64_t default_min = c.min_capacity_bps;
        c.initial_capacity_bps = default_initial;
        c.min_capacity_bps = default_min;
        u64("WIVRN_MULTIPATH_INITIAL_MBPS", c.initial_capacity_bps);
        if (c.initial_capacity_bps != default_initial)
            c.initial_capacity_bps *= 1'000'000;
        u64("WIVRN_MULTIPATH_MIN_KBPS", c.min_capacity_bps);
        if (c.min_capacity_bps != default_min)
            c.min_capacity_bps *= 1'000;
        u64("WIVRN_MULTIPATH_STALL_US", c.stall_us);
        u64("WIVRN_MULTIPATH_JITTER_THRESHOLD_US", c.jitter_threshold_us);
        u64("WIVRN_MULTIPATH_DEADLINE_US", c.target_deadline_us);
        u64("WIVRN_MULTIPATH_DUPLICATION_MARGIN_US", c.duplication_margin_us);
        u64("WIVRN_MULTIPATH_DUPLICATION_BUDGET", c.duplication_budget_bytes);
        u64("WIVRN_MULTIPATH_RETRANSMIT_BUDGET", c.retransmit_budget_bytes_per_s);
        u64("WIVRN_MULTIPATH_CACHE_BYTES", c.shard_cache_bytes);
        u64("WIVRN_MULTIPATH_CACHE_FRAMES", c.shard_cache_frames);
        u64("WIVRN_MULTIPATH_FEEDBACK_US", c.feedback_interval_us);
        u64("WIVRN_MULTIPATH_LOG_MS", c.log_interval_ms);
        real("WIVRN_MULTIPATH_JITTER_WEIGHT", c.jitter_weight);
        real("WIVRN_MULTIPATH_CAPACITY_FALL", c.capacity_fall);
        real("WIVRN_MULTIPATH_CAPACITY_RISE", c.capacity_rise);
        real("WIVRN_MULTIPATH_CONGESTION_LIMIT", c.duplication_congestion_limit);
        u64("WIVRN_MULTIPATH_PACING_WINDOW_US", c.pacing_window_us);
        u64("WIVRN_MULTIPATH_PACING_GAIN_PCT", c.pacing_gain_pct);
        u64("WIVRN_MULTIPATH_PACING_MAX_DEBT_US", c.pacing_max_debt_us);
        real("WIVRN_MULTIPATH_QUEUE_DROP_FACTOR", c.queue_drop_factor);
        u64("WIVRN_MULTIPATH_QUEUE_RISE_PCT", c.queue_rise_pct);
        u64("WIVRN_MULTIPATH_MIN_GAIN_PCT", c.pacing_min_gain_pct);
        if (const char * v = std::getenv("WIVRN_MULTIPATH_TX_IFACES"))
            c.tx_ifaces = v;

        if (const char * v = std::getenv("WIVRN_MULTIPATH_RETRANSMIT"))
            c.retransmit_enabled = std::string_view(v) != "0";
        if (const char * v = std::getenv("WIVRN_MULTIPATH_UPLINK"))
            c.uplink_steering = std::string_view(v) != "0";
        if (const char * v = std::getenv("WIVRN_MULTIPATH_PACING"))
            c.pacing_enabled = std::string_view(v) != "0";
        if (const char * v = std::getenv("WIVRN_MULTIPATH_QUEUE"))
            c.queue_feedback_enabled = std::string_view(v) != "0";

        if (c.min_capacity_bps == 0 or c.min_capacity_bps > c.max_capacity_bps)
            throw std::runtime_error("Invalid WIVRN_MULTIPATH_MIN_KBPS");
        if (c.capacity_fall <= 0.0 or c.capacity_fall > 1.0)
            throw std::runtime_error("Invalid WIVRN_MULTIPATH_CAPACITY_FALL");
        if (c.capacity_rise <= 0.0 or c.capacity_rise > 1.0)
            throw std::runtime_error("Invalid WIVRN_MULTIPATH_CAPACITY_RISE");
        if (c.target_deadline_us == 0)
            throw std::runtime_error("Invalid WIVRN_MULTIPATH_DEADLINE_US");
        if (c.shard_cache_bytes == 0 or c.shard_cache_frames == 0)
            throw std::runtime_error("Invalid WIVRN_MULTIPATH_CACHE_BYTES/CACHE_FRAMES");
        if (c.pacing_window_us == 0)
            throw std::runtime_error("Invalid WIVRN_MULTIPATH_PACING_WINDOW_US");
        if (c.pacing_gain_pct == 0 or c.pacing_gain_pct > 100)
            throw std::runtime_error("Invalid WIVRN_MULTIPATH_PACING_GAIN_PCT");
        if (c.pacing_max_debt_us < 1000)
            throw std::runtime_error("Invalid WIVRN_MULTIPATH_PACING_MAX_DEBT_US");
        if (c.queue_drop_factor <= 0.0 or c.queue_drop_factor > 1.0)
            throw std::runtime_error("Invalid WIVRN_MULTIPATH_QUEUE_DROP_FACTOR");
        if (c.queue_rise_pct == 0 or c.queue_rise_pct > 25)
            throw std::runtime_error("Invalid WIVRN_MULTIPATH_QUEUE_RISE_PCT");
        if (c.pacing_min_gain_pct == 0 or c.pacing_min_gain_pct > c.pacing_gain_pct)
            throw std::runtime_error("Invalid WIVRN_MULTIPATH_MIN_GAIN_PCT");

        return c;
    }
};

// Cumulative receiver-reported delivery counters for one path.
struct path_counters
{
    uint64_t delivered_shards = 0;
    uint64_t delivered_bytes = 0;
    uint64_t duplicate_shards = 0;
    uint64_t reorder_events = 0;
    uint64_t missing_shards = 0;
    // Frame whose last shard was most recently completed on this path.
    uint64_t last_frame_idx = 0;
    bool has_last_frame = false;
};

// Receiver report of shards still missing from a frame being assembled.
struct nack
{
    uint8_t stream_idx = 0;
    uint64_t frame_idx = 0;
    uint16_t first_missing = 0;
    uint16_t described = 0;
    uint64_t bitmap = 0;
};

struct feedback
{
    uint64_t seq = 0;
    std::array<path_counters, path_count> paths;
    std::array<nack, 2> nacks;
    uint8_t nack_count = 0;
};

struct path_state
{
    bool usable = false;
    bool healthy = true;
    uint64_t est_capacity_bps = 0;

    uint64_t submitted_bytes = 0;
    uint64_t delivered_bytes = 0;
    // Submission bytes for frames the receiver can no longer complete on this
    // path: dropped, or delivered first by the other path. They are not a queue.
    uint64_t retired_bytes = 0;
    uint64_t duplicate_shards = 0;
    uint64_t reorder_events = 0;
    uint64_t missing_shards = 0;

    // What was actually observed, kept apart from the estimates that drive the
    // decision. The pacing penalty is a projection the scheduler charges itself;
    // these are wall-clock measurements, so a reader can tell a pacing delay
    // that happened from a penalty that was only priced. `latency_window` holds
    // the receiver-reported turnaround samples themselves (downlink + receiver
    // + feedback hop), `send_call_window` the time the submit call took and
    // `send_gap_window` the gap between successive submissions on this path.
    sample_window latency_window;
    sample_window send_call_window;
    sample_window send_gap_window;
    time_point last_send_at{};
    // Completions that could be checked against their frame's own deadline, and
    // how many arrived after it. Loop metric: the feedback hop is included, so
    // the rate is comparable between arms rather than absolute.
    uint64_t deadline_samples = 0;
    uint64_t deadline_misses = 0;

    // Delivery turnaround samples: frame submission to the feedback that
    // reported its completion on this path.
    uint64_t latency_ewma_us = 0;
    uint64_t jitter_ewma_us = 0;
    uint64_t latency_min_us = 0;

    uint64_t delivered_rate_bps = 0;

    // Feedback intervals without a latency sample, and clean intervals while
    // recovering without delivery. See the blind recovery in note_feedback.
    uint32_t blind_intervals = 0;
    uint32_t blind_healthy_intervals = 0;

    // True while latency/jitter still hold the value fabricated by a submit
    // stall rather than a receiver measurement.
    bool penalty_from_stall = false;

    uint32_t stall_events = 0;
    uint32_t degraded_samples = 0;
    uint32_t healthy_samples = 0;

    time_point last_progress{};
    time_point last_feedback{};
    time_point enabled_at{};
    // Pacing debt: bytes submitted on this path that its capacity estimate has
    // not drained yet, capped at pacing_max_debt_us of wire time. It is the
    // estimate's own bound on queues the receiver cannot report.
    uint64_t pace_debt_bytes = 0;
    // Shards pacing moved off this path, so the effect is measured rather than
    // inferred from the split afterwards.
    uint64_t pace_steered = 0;
    time_point pace_refill_at{};
    // Percentage of the capacity estimate this path may currently be fed at;
    // tightened on measured egress drops and raised back gradually.
    uint64_t pace_allow_pct = 0;
    // Bytes the kernel reports queued on the path's egress interface, and the
    // cumulative egress drops observed there.
    uint64_t queue_bytes = 0;
    uint64_t queue_drops_observed = 0;
    // Feedback samples in which new egress drops were seen.
    uint64_t pace_drop_events = 0;
};

class scheduler
{
  public:
    struct shard_info
    {
        uint8_t stream_idx = 0;
        uint64_t frame_idx = 0;
        uint16_t shard_idx = 0;
        bool first = false;
        bool last = false;
        uint64_t wire_bytes = 0;
    };

    // Indices into the shard_info span handed to schedule(), in send order.
    struct plan
    {
        std::array<std::vector<uint16_t>, path_count> shards;
        uint64_t duplicated_bytes = 0;
        uint64_t projected_arrival_us[path_count] = {0, 0};
    };

    explicit scheduler(config cfg = config()) :
            _cfg(cfg)
    {
        for (auto & p: _paths)
        {
            p.est_capacity_bps = _cfg.initial_capacity_bps;
            p.pace_allow_pct = _cfg.pacing_gain_pct;
        }
        _paths[primary].usable = true;
        _uplink_path = primary;
    }

    const config & cfg() const
    {
        return _cfg;
    }

    // Test/observation hook: the configuration is normally fixed at startup.
    config & mutable_config()
    {
        return _cfg;
    }

    mode current_mode() const
    {
        return _cfg.mode;
    }

    void note_path_up(path_index p, uint64_t seed_capacity_bps = 0)
    {
        auto & s = _paths[p];
        s.usable = true;
        s.healthy = true;
        s.est_capacity_bps = seed_capacity_bps ? seed_capacity_bps : _cfg.initial_capacity_bps;
        s.latency_ewma_us = 0;
        s.jitter_ewma_us = 0;
        s.penalty_from_stall = false;
        s.pace_debt_bytes = 0;
        s.pace_steered = 0;
        s.pace_refill_at = {};
        s.pace_allow_pct = _cfg.pacing_gain_pct;
        s.queue_bytes = 0;
        s.latency_window.clear();
        s.send_call_window.clear();
        s.send_gap_window.clear();
        s.last_send_at = {};
        s.deadline_samples = 0;
        s.deadline_misses = 0;
        s.last_progress = clock::now();
        s.enabled_at = s.last_progress;
    }

    void note_path_down(path_index p)
    {
        _paths[p].usable = false;
    }

    bool path_usable(path_index p) const
    {
        return _paths[p].usable;
    }

    const path_state & state(path_index p) const
    {
        return _paths[p];
    }

    // Either path may carry the whole stream, so multipath is only in play
    // when a second path is actually usable.
    bool multipath_active() const
    {
        return _cfg.mode != mode::off and _paths[primary].usable and _paths[secondary].usable;
    }

    uint64_t outstanding_bytes(path_index p) const
    {
        const auto & s = _paths[p];
        // Charging a path forever for shards the receiver will never credit -
        // dropped ones, or ones the other path delivered first - makes a lossy
        // path look permanently congested and pins its capacity estimate low.
        const uint64_t accounted = s.delivered_bytes + s.retired_bytes;
        return s.submitted_bytes - std::min(s.submitted_bytes, accounted);
    }

    // Projected time until an additional extra_bytes would be delivered on p.
    uint64_t projected_arrival_us(path_index p, uint64_t extra_bytes) const
    {
        return projected_arrival_us_with(p, extra_bytes, outstanding_bytes(p));
    }

    // What pacing charges a path, as microseconds of wire time. Zero when
    // pacing is off, which keeps single-link operation and the fixed-split and
    // full-redundancy controls exactly as they were.
    uint64_t pacing_penalty_us(path_index p) const
    {
        const auto & s = _paths[p];
        if (not pacing_active() or s.pace_debt_bytes == 0)
            return 0;
        const uint64_t capacity = std::clamp(s.est_capacity_bps, _cfg.min_capacity_bps, _cfg.max_capacity_bps);
        return s.pace_debt_bytes * 8'000'000ull / capacity;
    }

    // The host's own egress counters for a path: bytes the kernel says are
    // queued on the interface, and the cumulative datagrams it has dropped.
    // Queue bytes are priced as wire time like any other queue, capped so a
    // surprising reading cannot dominate the projection; new drops both price a
    // debt at once and cut what the path may be fed, recovered slowly.
    void note_path_queue_state(path_index p, uint64_t queue_bytes, uint64_t dropped_total, time_point now)
    {
        if (not pacing_active() or not _cfg.queue_feedback_enabled)
            return;
        auto & s = _paths[p];
        const uint64_t capacity = std::clamp(s.est_capacity_bps, _cfg.min_capacity_bps, _cfg.max_capacity_bps);
        const uint64_t cap_bytes = capacity * _cfg.pacing_max_debt_us / 8'000'000ull;
        s.queue_bytes = std::min(queue_bytes, cap_bytes);
        if (dropped_total > s.queue_drops_observed)
        {
            const uint64_t delta = dropped_total - s.queue_drops_observed;
            const uint64_t debt = s.pace_debt_bytes + delta * reference_bytes;
            s.pace_debt_bytes = std::min(debt, cap_bytes);
            s.pace_allow_pct = std::max(_cfg.pacing_min_gain_pct,
                                        static_cast<uint64_t>(double(s.pace_allow_pct) * _cfg.queue_drop_factor));
            ++s.pace_drop_events;
            s.pace_refill_at = now;
        }
        else if (dropped_total == s.queue_drops_observed and s.pace_allow_pct < _cfg.pacing_gain_pct)
        {
            s.pace_allow_pct = std::min(_cfg.pacing_gain_pct, s.pace_allow_pct + _cfg.queue_rise_pct);
        }
        // A counter that went backwards is an interface reset or a different
        // device behind the same name; follow it without reading it as recovery.
        s.queue_drops_observed = dropped_total;
    }

    // Kernel accepted bytes. Not delivery: outstanding grows here and only
    // shrinks on receiver feedback.
    void note_submitted(path_index p, uint64_t bytes, time_point now)
    {
        auto & s = _paths[p];
        s.submitted_bytes += bytes;
        note_pacing_charge(s, bytes, now);
        if (_first_submit == time_point{})
            _first_submit = now;
    }

    // Credit accepted bytes to the video frame they belong to, so that bytes
    // whose frame is out of reach stop counting as a queue on this path.
    void note_frame_bytes(path_index p, uint64_t frame_idx, uint64_t bytes)
    {
        auto & slot = _frame_bytes[frame_idx % frame_bytes_slots];
        if (not slot.valid or slot.frame_idx != frame_idx)
        {
            // The slot held a frame at least frame_bytes_slots behind this one,
            // which at video rates is far beyond any frame deadline.
            if (slot.valid)
                retire_slot(slot);
            slot = {};
            slot.valid = true;
            slot.frame_idx = frame_idx;
        }
        slot.submitted[p] += bytes;
    }

    // Immediate reaction: the kernel refused the datagram, or the send failed.
    void note_stall(path_index p, time_point now)
    {
        auto & s = _paths[p];
        ++s.stall_events;
        s.healthy = false;
        s.degraded_samples = std::max<uint32_t>(1, s.degraded_samples);
        s.healthy_samples = 0;
        s.est_capacity_bps = std::max(_cfg.min_capacity_bps, uint64_t(double(s.est_capacity_bps) * 0.5));
        s.latency_ewma_us = std::max(s.latency_ewma_us, _cfg.stall_us);
        // A submit stall is not a jitter measurement; keep it below the
        // excessive-jitter threshold so a recovered path can clear it.
        s.jitter_ewma_us = std::max(s.jitter_ewma_us, _cfg.stall_us / 4);
        s.penalty_from_stall = true;
        s.last_progress = now;
    }

    // Remember when the last shard of a frame went out on each path, so
    // receiver feedback naming that frame yields a per-path latency sample.
    void note_frame_submitted(uint64_t frame_idx, path_index p, time_point when)
    {
        auto & slot = _frame_submit[frame_idx % frame_submit_slots];
        if (slot.frame_idx != frame_idx)
        {
            slot = {};
            slot.frame_idx = frame_idx;
        }
        slot.submitted[p] = when;
    }

    void note_frame_deadline(uint8_t stream_idx, uint64_t frame_idx, time_point deadline)
    {
        for (auto & d: _deadlines)
            if (d.valid and d.stream_idx == stream_idx and d.frame_idx == frame_idx)
                return;
        for (auto & d: _deadlines)
            if (not d.valid)
            {
                d = {stream_idx, frame_idx, deadline, true};
                return;
            }
        // Reuse the oldest slot: deadlines are short lived, memory is bounded.
        auto oldest = std::min_element(_deadlines.begin(), _deadlines.end(),
                                       [](const auto & a, const auto & b) { return a.deadline < b.deadline; });
        *oldest = {stream_idx, frame_idx, deadline, true};
    }

    // Receiver feedback names a frame but not a stream, so a completion is
    // checked against the earliest deadline recorded for that frame.
    std::optional<time_point> earliest_deadline_for_frame(uint64_t frame_idx) const
    {
        std::optional<time_point> best;
        for (const auto & d: _deadlines)
            if (d.valid and d.frame_idx == frame_idx and (not best or d.deadline < *best))
                best = d.deadline;
        return best;
    }

    std::optional<time_point> frame_deadline(uint8_t stream_idx, uint64_t frame_idx) const
    {
        for (const auto & d: _deadlines)
            if (d.valid and d.stream_idx == stream_idx and d.frame_idx == frame_idx)
                return d.deadline;
        return {};
    }

    // Receiver-driven input: cumulative per-path delivery counters plus the
    // frame index most recently completed on each path.
    void note_feedback(const feedback & fb, time_point now)
    {
        if (_feedback_seq && fb.seq <= *_feedback_seq)
            return; // duplicated feedback on the control channel
        _feedback_seq = fb.seq;

        for (size_t i = 0; i < path_count; ++i)
        {
            auto & s = _paths[i];
            const auto & c = fb.paths[i];
            if (not s.usable)
                continue;

            if (s.last_feedback.time_since_epoch().count() == 0)
            {
                s.last_feedback = now;
                s.last_progress = now;
                s.delivered_bytes = c.delivered_bytes;
                continue;
            }

            const auto dt_us = uint64_t(std::max<int64_t>(0, (now - s.last_feedback) / std::chrono::microseconds(1)));
            s.last_feedback = now;

            const bool progressed = c.delivered_bytes > s.delivered_bytes;
            if (progressed)
                s.last_progress = now;

            const uint64_t delivered_delta = c.delivered_bytes - s.delivered_bytes;
            s.delivered_bytes = c.delivered_bytes;
            s.duplicate_shards = c.duplicate_shards;
            s.reorder_events = c.reorder_events;
            s.missing_shards = c.missing_shards;

            // Everything the receiver completed before this frame can no longer
            // be recovered on this path, so it is no longer in flight here.
            if (c.has_last_frame)
                retire_before(path_index(i), c.last_frame_idx);

            if (dt_us > 0)
                s.delivered_rate_bps = delivered_delta * 8'000'000ull / dt_us;

            // Capacity follows measured delivery: fall fast, rise gradually.
            if (s.delivered_rate_bps)
            {
                if (s.delivered_rate_bps < s.est_capacity_bps)
                    s.est_capacity_bps = std::max(_cfg.min_capacity_bps,
                                                   uint64_t(double(s.est_capacity_bps) * (1.0 - _cfg.capacity_fall)
                                                            + double(s.delivered_rate_bps) * _cfg.capacity_fall));
                else
                    // Recovery is bounded per sample (multiplicative increase),
                    // so a path that stalled cannot instantly reclaim its old
                    // share of the stream.
                    s.est_capacity_bps = std::min(_cfg.max_capacity_bps,
                                                   s.est_capacity_bps + uint64_t(double(s.est_capacity_bps) * _cfg.capacity_rise));
            }

            // Per-path latency sample.
            bool latency_sampled = false;
            if (c.has_last_frame)
                if (auto sent = frame_submit_time(c.last_frame_idx, path_index(i)); sent)
                {
                    latency_sampled = true;
                    const uint64_t sample_us = uint64_t(std::max<int64_t>(0, (now - *sent) / std::chrono::microseconds(1)));
                    s.latency_window.note(sample_us);
                    if (auto due = earliest_deadline_for_frame(c.last_frame_idx); due)
                    {
                        ++s.deadline_samples;
                        if (now > *due)
                            ++s.deadline_misses;
                    }
                    if (s.latency_ewma_us == 0)
                    {
                        s.latency_ewma_us = sample_us;
                        s.latency_min_us = sample_us;
                        s.penalty_from_stall = false;
                    }
                    else
                    {
                        const uint64_t deviation = sample_us > s.latency_ewma_us ? sample_us - s.latency_ewma_us
                                                                                : s.latency_ewma_us - sample_us;
                        if (sample_us < s.latency_ewma_us)
                            s.latency_ewma_us = uint64_t(double(s.latency_ewma_us) * 0.5 + double(sample_us) * 0.5);
                        else
                            s.latency_ewma_us = uint64_t(double(s.latency_ewma_us) * 0.9 + double(sample_us) * 0.1);
                        s.jitter_ewma_us = uint64_t(double(s.jitter_ewma_us) * 0.8 + double(deviation) * 0.2);
                        s.latency_min_us = std::min(s.latency_min_us ? s.latency_min_us : sample_us, sample_us);
                        s.penalty_from_stall = false;
                    }
                }

            // Deterioration is immediate; recovery needs several clean samples.
            const bool stalled = not progressed and outstanding_bytes(path_index(i)) > 0 and dt_us >= _cfg.stall_us;
            const bool jitter_excessive = s.jitter_ewma_us >= _cfg.jitter_threshold_us;

            // A clean sample decays the penalties measured earlier, otherwise a
            // single submit stall or jitter spike would mark the path degraded
            // forever. Latency and jitter samples restore these values as soon
            // as the receiver reports them again.
            if (progressed && !stalled && !jitter_excessive && s.penalty_from_stall)
            {
                s.jitter_ewma_us = uint64_t(double(s.jitter_ewma_us) * 0.5);
                if (s.latency_ewma_us && s.latency_min_us && s.latency_ewma_us > s.latency_min_us)
                    s.latency_ewma_us = std::max(s.latency_min_us, uint64_t(double(s.latency_ewma_us) * 0.9));
                if (s.jitter_ewma_us <= _cfg.stall_us / 8)
                    s.penalty_from_stall = false;
            }

            if (stalled or jitter_excessive)
            {
                if (s.healthy)
                {
                    s.healthy = false;
                    s.est_capacity_bps = std::max(_cfg.min_capacity_bps, uint64_t(double(s.est_capacity_bps) * 0.5));
                }
                ++s.degraded_samples;
                s.healthy_samples = 0;
                if (stalled)
                    ++s.stall_events;
            }
            else if (not s.healthy)
            {
                if (progressed)
                    ++s.healthy_samples;
                // Hysteresis: heal only after several clean intervals, and only
                // once jitter is clearly under the threshold.
                if (s.healthy_samples >= 3 and s.jitter_ewma_us < _cfg.jitter_threshold_us / 2 and progressed)
                {
                    s.healthy = true;
                    s.degraded_samples = 0;
                }
            }

            // Carrying nothing is not evidence of a slow link: a path the
            // scheduler has stopped feeding produces no delivery samples, so
            // sample-driven recovery alone leaves it pinned wherever one queue
            // drain put it. After a confirmation streak of quiet intervals,
            // recover it blindly: penalties decay and capacity climbs by the
            // same bounded step as measured recovery, capped at the
            // conservative seed. Any real sample takes over immediately, and a
            // fresh stall halves the estimate again on the spot.
            if (latency_sampled)
            {
                s.blind_intervals = 0;
                s.blind_healthy_intervals = 0;
            }
            else if (not stalled)
                ++s.blind_intervals;

            if (s.blind_intervals >= recovery_confirm_intervals and not stalled)
            {
                if (s.jitter_ewma_us > _cfg.stall_us / 8)
                    s.jitter_ewma_us = std::max(_cfg.stall_us / 8, uint64_t(double(s.jitter_ewma_us) * 0.5));
                if (s.latency_min_us and s.latency_ewma_us > s.latency_min_us)
                    s.latency_ewma_us = std::max(s.latency_min_us, uint64_t(double(s.latency_ewma_us) * 0.7));
                if (s.jitter_ewma_us <= _cfg.stall_us / 8)
                    s.penalty_from_stall = false;

                if (not s.healthy and s.jitter_ewma_us < _cfg.jitter_threshold_us / 2
                    && ++s.blind_healthy_intervals >= 3)
                {
                    s.healthy = true;
                    s.degraded_samples = 0;
                    s.blind_healthy_intervals = 0;
                }

                if (s.healthy and s.est_capacity_bps < _cfg.initial_capacity_bps)
                    s.est_capacity_bps = std::min(_cfg.initial_capacity_bps,
                                                   s.est_capacity_bps
                                                       + uint64_t(double(s.est_capacity_bps) * _cfg.capacity_rise));
            }
        }

        if (not _uplink_path)
            _uplink_path = primary;
        if (_cfg.uplink_steering)
        {
            const auto best = best_path();
            if (_uplink_path && best != *_uplink_path)
            {
                const uint64_t current = projected_arrival_us(*_uplink_path, 0);
                const uint64_t candidate = projected_arrival_us(best, 0);
                if (candidate < uint64_t(double(current) * _cfg.uplink_switch_ratio))
                {
                    if (++_uplink_candidate_streak >= _cfg.uplink_confirm_samples)
                    {
                        _uplink_path = best;
                        _uplink_candidate_streak = 0;
                    }
                }
                else
                    _uplink_candidate_streak = 0;
            }
            else
                _uplink_candidate_streak = 0;
        }
    }

    std::optional<path_index> uplink_path() const
    {
        if (not _cfg.uplink_steering or not multipath_active())
            return {};
        return _uplink_path;
    }

    plan schedule(std::span<const shard_info> shards, time_point now)
    {
        plan p;
        if (_cfg.mode == mode::off)
        {
            p.shards[primary].reserve(shards.size());
            for (size_t i = 0; i < shards.size(); ++i)
                p.shards[primary].push_back(uint16_t(i));
            return p;
        }

        // Per-plan projections start from the committed state.
        uint64_t projected_outstanding[path_count];
        for (size_t i = 0; i < path_count; ++i)
            projected_outstanding[i] = outstanding_bytes(path_index(i));

        uint64_t duplicated = 0;
        size_t round_robin = 0;
        const size_t usable = usable_path_count();

        for (size_t i = 0; i < shards.size(); ++i)
        {
            const auto & shard = shards[i];
            std::optional<time_point> deadline = frame_deadline(shard.stream_idx, shard.frame_idx);
            const uint64_t remaining_us = deadline
                                                  ? uint64_t(std::max<int64_t>(0, (*deadline - now) / std::chrono::microseconds(1)))
                                                  : _cfg.target_deadline_us;

            path_index chosen = primary;
            if (_cfg.mode == mode::fixed_split and usable == path_count)
            {
                chosen = path_index(round_robin++ % path_count);
                while (not _paths[chosen].usable)
                    chosen = path_index(round_robin++ % path_count);
            }
            else
            {
                uint64_t best = std::numeric_limits<uint64_t>::max();
                uint64_t best_unpaced = std::numeric_limits<uint64_t>::max();
                path_index best_unpaced_path = primary;
                for (size_t j = 0; j < path_count; ++j)
                {
                    if (not _paths[j].usable)
                        continue;
                    const uint64_t pace_us = pacing_penalty_us(path_index(j));
                    const uint64_t arrival = projected_arrival_us_with(path_index(j), shard.wire_bytes, projected_outstanding[j]);
                    if (arrival < best)
                    {
                        best = arrival;
                        chosen = path_index(j);
                    }
                    // The same comparison with the pacing term taken back out,
                    // so a shard that pacing moved is counted at the moment it
                    // moves rather than guessed from the split afterwards.
                    const uint64_t unpaced = arrival > pace_us ? arrival - pace_us : 0;
                    if (unpaced < best_unpaced)
                    {
                        best_unpaced = unpaced;
                        best_unpaced_path = path_index(j);
                    }
                }
                if (best_unpaced_path != chosen)
                    _paths[best_unpaced_path].pace_steered++;
            }

            p.shards[chosen].push_back(uint16_t(i));
            projected_outstanding[chosen] += shard.wire_bytes;
            p.projected_arrival_us[chosen] = std::max(p.projected_arrival_us[chosen],
                                                      projected_arrival_us_with(chosen, 0, projected_outstanding[chosen]));

            const path_index other = path_index(size_t(chosen) == 0 ? 1 : 0);
            if (not _paths[other].usable)
                continue;

            const bool redundancy = _cfg.mode == mode::full_redundancy;
            const uint64_t projected = projected_arrival_us_with(chosen, 0, projected_outstanding[chosen]);
            const bool at_risk = projected + _cfg.duplication_margin_us > remaining_us;
            const bool control_shard = _cfg.duplicate_control_shards and (shard.first or shard.last);
            const bool budget_left = duplicated < _cfg.duplication_budget_bytes;

            // Congestion guard: duplicating into a saturated aggregate adds
            // loss, so stop once the offered rate approaches capacity.
            const uint64_t aggregate_capacity = _paths[primary].est_capacity_bps + _paths[secondary].est_capacity_bps;
            const uint64_t offered = offered_rate_bps(now);
            const bool congested = aggregate_capacity && offered > uint64_t(double(aggregate_capacity) * _cfg.duplication_congestion_limit);

            // Full redundancy is an explicit experimental control and is not
            // capped by the opportunistic duplication budget or the congestion guard.
            const bool opportunistic = _cfg.mode == mode::adaptive && budget_left && !congested
                                        && (at_risk || control_shard);
            if (redundancy || opportunistic)
            {
                p.shards[other].push_back(uint16_t(i));
                duplicated += shard.wire_bytes;
            }
        }

        p.duplicated_bytes = duplicated;
        return p;
    }

    // Retransmission accounting: bounded by a per-second budget.
    bool retransmit_allowed(size_t bytes, time_point now)
    {
        if (not _cfg.retransmit_enabled or not multipath_active())
            return false;
        if (now - _retransmit_window_start >= std::chrono::seconds(1))
        {
            _retransmit_window_start = now;
            _retransmit_bytes_in_window = 0;
        }
        if (_retransmit_bytes_in_window + bytes > _cfg.retransmit_budget_bytes_per_s)
            return false;
        _retransmit_bytes_in_window += bytes;
        return true;
    }

    // Path with the lowest projected arrival for a single extra datagram.
    path_index best_path() const
    {
        path_index best = primary;
        uint64_t best_arrival = std::numeric_limits<uint64_t>::max();
        for (size_t i = 0; i < path_count; ++i)
        {
            if (not _paths[i].usable)
                continue;
            const uint64_t arrival = projected_arrival_us(path_index(i), 0);
            if (arrival < best_arrival)
            {
                best_arrival = arrival;
                best = path_index(i);
            }
        }
        return best;
    }

    // Wall-clock facts about a submission: how long the submit call took and how
    // long since the previous one. Pacing is expected to change the split and the
    // projections; whether it also changes real submission delay is measured here
    // rather than assumed either way. Values are capped at one second.
    void note_send_observed(path_index p, uint64_t send_us, time_point now)
    {
        auto & s = _paths[p];
        if (s.last_send_at != time_point{})
        {
            const auto gap_us = std::max<int64_t>(0, (now - s.last_send_at) / std::chrono::microseconds(1));
            s.send_gap_window.note(std::min<uint64_t>(uint64_t(gap_us), 1'000'000));
        }
        s.last_send_at = now;
        s.send_call_window.note(std::min(send_us, uint64_t(1'000'000)));
    }

    std::string state_line() const
    {
        std::ostringstream out;
        out << "mode=" << mode_name(_cfg.mode);
        for (size_t i = 0; i < path_count; ++i)
        {
            const auto & s = _paths[i];
            out << " p" << i << "{" << (s.usable ? "up" : "down") << (s.healthy ? "" : ",degraded")
                << ",cap_mbps=" << (s.est_capacity_bps / 1'000'000) << ",outstanding=" << outstanding_bytes(path_index(i))
                << ",lat_us=" << s.latency_ewma_us << ",jit_us=" << s.jitter_ewma_us << ",stalls=" << s.stall_events
                << ",retired=" << s.retired_bytes << ",pace_us=" << pacing_penalty_us(path_index(i))
                << ",pace_steered=" << s.pace_steered << ",pace_allow=" << s.pace_allow_pct
                << ",queue_bytes=" << s.queue_bytes << ",pace_drops=" << s.pace_drop_events << ",dup=" << s.duplicate_shards
                << ",reorder=" << s.reorder_events << ",missing=" << s.missing_shards;
            const auto lat = s.latency_window.percentile();
            const auto send = s.send_call_window.percentile();
            const auto gap = s.send_gap_window.percentile();
            out << ",lat_p50=" << lat.p50 << ",lat_p95=" << lat.p95 << ",lat_p99=" << lat.p99 << ",lat_n=" << lat.count
                << ",late_fb=" << s.deadline_misses << "/" << s.deadline_samples << ",send_p95=" << send.p95
                << ",send_max=" << send.max << ",gap_p95=" << gap.p95;
            out << "}";
        }
        return out.str();
    }

  private:
    struct frame_submit
    {
        uint64_t frame_idx = std::numeric_limits<uint64_t>::max();
        std::array<time_point, path_count> submitted{};
    };

    struct deadline_slot
    {
        uint8_t stream_idx = 0;
        uint64_t frame_idx = 0;
        time_point deadline{};
        bool valid = false;
    };

    struct frame_bytes_slot
    {
        bool valid = false;
        uint64_t frame_idx = 0;
        std::array<uint64_t, path_count> submitted{};
        std::array<bool, path_count> retired{};
    };

    void retire_slot(frame_bytes_slot & slot)
    {
        for (size_t i = 0; i < path_count; ++i)
            if (not slot.retired[i])
            {
                slot.retired[i] = true;
                _paths[i].retired_bytes += slot.submitted[i];
            }
    }

    void retire_before(path_index p, uint64_t frame_idx)
    {
        for (auto & slot: _frame_bytes)
            if (slot.valid and slot.frame_idx < frame_idx and not slot.retired[p])
            {
                slot.retired[p] = true;
                _paths[p].retired_bytes += slot.submitted[p];
            }
    }

    // Quiet feedback intervals before an unmeasured path may start recovering
    // (about 0.2 s at the default 25 ms feedback cadence).
    static constexpr uint32_t recovery_confirm_intervals = 8;

    static constexpr size_t frame_submit_slots = 64;
    // Frames whose submitted bytes are still tracked per path. At 120 fps this
    // covers about half a second, well past the frame deadline window.
    static constexpr size_t frame_bytes_slots = 64;
    // Reference datagram used for the serialization-delay term.
    static constexpr uint64_t reference_bytes = 1'400;

    uint64_t projected_arrival_us_with(path_index p, uint64_t extra_bytes, uint64_t outstanding) const
    {
        const auto & s = _paths[p];
        if (not s.usable)
            return std::numeric_limits<uint64_t>::max() / 4;
        const uint64_t capacity = std::clamp(s.est_capacity_bps, _cfg.min_capacity_bps, _cfg.max_capacity_bps);
        const uint64_t queue_us = (outstanding + extra_bytes) * 8'000'000ull / capacity;
        // One-MTU serialization delay: even an idle path is not instantaneous,
        // so a faster path must win ties.
        const uint64_t serialization_us = reference_bytes * 8'000'000ull / capacity;
        const uint64_t base_us = (s.latency_ewma_us ? s.latency_ewma_us / 2 : 500) + serialization_us;
        uint64_t penalty_us = static_cast<uint64_t>(_cfg.jitter_weight * double(s.jitter_ewma_us));
        // Bytes the kernel says are queued on the way out: the queue receiver
        // feedback cannot report. Capped where it was read, so bounded.
        const uint64_t queue_report_us = s.queue_bytes * 8'000'000ull / capacity;
        if (not s.healthy)
            penalty_us += _cfg.degraded_penalty_us;
        return queue_us + penalty_us + pacing_penalty_us(p) + queue_report_us + base_us;
    }

    size_t usable_path_count() const
    {
        size_t count = 0;
        for (size_t i = 0; i < path_count; ++i)
            if (_paths[i].usable)
                ++count;
        return count;
    }

    uint64_t offered_rate_bps(time_point now) const
    {
        if (_first_submit == time_point{})
            return 0;
        const uint64_t span = uint64_t(std::max<int64_t>(1, (now - _first_submit) / std::chrono::microseconds(1)));
        return (_paths[primary].submitted_bytes + _paths[secondary].submitted_bytes) * 8'000'000ull / span;
    }

    std::optional<time_point> frame_submit_time(uint64_t frame_idx, path_index p) const
    {
        const auto & slot = _frame_submit[frame_idx % frame_submit_slots];
        if (slot.frame_idx != frame_idx)
            return {};
        if (slot.submitted[p] == time_point{})
            return {};
        return slot.submitted[p];
    }

    config _cfg;
    std::array<path_state, path_count> _paths{};
    // Pacing only applies where there is a second path to steer to: a lone
    // link has nowhere to move bytes, and the fixed-split and full-redundancy
    // controls stay the faithful experiments they were measured as.
    bool pacing_active() const
    {
        return _cfg.pacing_enabled && _cfg.mode == mode::adaptive && multipath_active();
    }

    // Feed a submission into the path's drain accounting: the estimate says the
    // path drains capacity x gain per unit time, so anything submitted faster
    // than that is debt and costs the path wire time until the estimate says it
    // has been paid off.
    void note_pacing_charge(path_state & s, uint64_t bytes, time_point now)
    {
        if (not pacing_active())
            return;
        const uint64_t capacity = std::clamp(s.est_capacity_bps, _cfg.min_capacity_bps, _cfg.max_capacity_bps);
        const uint64_t debt_cap_bytes = capacity * _cfg.pacing_max_debt_us / 8'000'000ull;
        if (s.pace_refill_at == time_point{})
            s.pace_refill_at = now;
        const uint64_t elapsed_us = uint64_t(std::max<int64_t>(0, (now - s.pace_refill_at) / std::chrono::microseconds(1)));
        s.pace_refill_at = now;
        const uint64_t drained = capacity * s.pace_allow_pct / 100 * elapsed_us / 8'000'000ull;
        const uint64_t charged = s.pace_debt_bytes + bytes;
        const uint64_t debt = charged > drained ? charged - drained : 0;
        s.pace_debt_bytes = std::min(debt, debt_cap_bytes);
    }

    std::array<frame_submit, frame_submit_slots> _frame_submit{};
    std::array<frame_bytes_slot, frame_bytes_slots> _frame_bytes{};
    std::array<deadline_slot, 16> _deadlines{};
    std::optional<uint64_t> _feedback_seq;
    std::optional<path_index> _uplink_path;
    uint32_t _uplink_candidate_streak = 0;
    time_point _first_submit{};
    time_point _retransmit_window_start{};
    uint64_t _retransmit_bytes_in_window = 0;
};

// Receiver-side accounting for both paths. Kept separate from the decoder
// accumulator so the counters are unit testable without a decoder.
class delivery_tracker
{
  public:
    enum class outcome : uint8_t
    {
        accepted,
        duplicate,
        reorder,
    };

    // already_present and out_of_order come from the accumulator, which owns
    // the frame window and therefore bounds the deduplication state.
    //
    // Per-frame assembly spread, measured on the receiver's own clock: the
    // first shard of a frame to the shard that completes it. Unlike the sender's
    // turnaround sample it carries no feedback hop, so it is the clean measure of
    // what spreading a frame across two paths costs in delivery time, and
    // `late_frames` counts the frames whose spread passed the transport's own
    // deadline. Frames that never complete are not sampled (they show up in the
    // missing counters instead), and a completion is sampled once.
    struct delivery_spread_stats
    {
        uint64_t spread_frames = 0;
        uint64_t late_frames = 0;
        sample_window::stats spread{};
    };

    void set_deadline_threshold_us(uint64_t us)
    {
        _deadline_threshold_us = us;
    }

    delivery_spread_stats spread_stats() const
    {
        return {_spread_frames, _late_frames, _spreads.percentile()};
    }

    // frame_complete must mean "the shard that carries the frame timing arrived
    // on this path", because the sender turns last_frame_idx into a one-way
    // delay sample by subtracting its own submission time for that frame. A
    // partial frame would price a shard in flight as if it were a completed
    // frame, and that latency estimate drives the scheduling decision.
    // `now` is the receive time; without it the spread stays unmeasured and the
    // counters behave exactly as they did.
    outcome record(path_index p,
                   uint64_t wire_bytes,
                   bool already_present,
                   bool out_of_order,
                   uint64_t frame_idx,
                   bool frame_complete = false,
                   time_point now = {})
    {
        note_arrival(frame_idx, now);
        auto & c = _counters[p];
        if (already_present)
        {
            ++c.duplicate_shards;
            // A duplicate that completes the frame is still the completion the
            // sender needs; first-arrival deduplication does not hide it.
            if (frame_complete)
                note_frame_complete(p, frame_idx, now);
            return outcome::duplicate;
        }
        ++c.delivered_shards;
        c.delivered_bytes += wire_bytes;
        if (out_of_order)
            ++c.reorder_events;
        if (frame_complete)
            note_frame_complete(p, frame_idx, now);
        return out_of_order ? outcome::reorder : outcome::accepted;
    }

    void note_missing(path_index p, uint64_t missing_shards)
    {
        _counters[p].missing_shards += missing_shards;
    }

    // Gaps in the frame the receiver is still assembling: retransmission candidates.
    void note_frame_gap(path_index p, const nack & gap)
    {
        _gaps[p] = gap;
    }

    void note_frame_complete(path_index p, uint64_t frame_idx, time_point now = {})
    {
        _gaps[p] = {};
        _counters[p].last_frame_idx = std::max(_counters[p].last_frame_idx, frame_idx);
        _counters[p].has_last_frame = true;
        note_completion_spread(frame_idx, now);
    }

    const path_counters & counters(path_index p) const
    {
        return _counters[p];
    }

    std::array<path_counters, path_count> counters() const
    {
        return _counters;
    }

    feedback build_feedback(uint64_t seq) const
    {
        feedback fb;
        fb.seq = seq;
        fb.paths = _counters;
        fb.nack_count = 0;
        for (size_t p = 0; p < path_count; ++p)
            if (_gaps[p].described and fb.nack_count < fb.nacks.size())
            {
                fb.nacks[fb.nack_count++] = _gaps[p];
            }
        return fb;
    }

  private:
    static constexpr size_t arrival_slots = 64;

    struct frame_arrival
    {
        uint64_t frame_idx = 0;
        bool valid = false;
        time_point first{};
        time_point last{};
    };

    void note_arrival(uint64_t frame_idx, time_point now)
    {
        if (now == time_point{})
            return;
        auto & slot = _arrivals[frame_idx % arrival_slots];
        if (not slot.valid or slot.frame_idx != frame_idx)
        {
            slot = {frame_idx, true, now, now};
            return;
        }
        if (now > slot.last)
            slot.last = now;
    }

    void note_completion_spread(uint64_t frame_idx, time_point now)
    {
        if (now == time_point{})
            return;
        auto & slot = _arrivals[frame_idx % arrival_slots];
        if (not slot.valid or slot.frame_idx != frame_idx)
            return; // sampled already, or the frame started before tracking did
        slot.valid = false;
        const auto us = uint64_t(std::max<int64_t>(0, (std::max(now, slot.last) - slot.first) / std::chrono::microseconds(1)));
        _spreads.note(us);
        ++_spread_frames;
        if (_deadline_threshold_us != 0 and us > _deadline_threshold_us)
            ++_late_frames;
    }

    std::array<path_counters, path_count> _counters{};
    std::array<nack, path_count> _gaps{};
    std::array<frame_arrival, arrival_slots> _arrivals{};
    sample_window _spreads{};
    uint64_t _spread_frames = 0;
    uint64_t _late_frames = 0;
    uint64_t _deadline_threshold_us = 0;
};

// Which socket the packet currently being deserialized arrived on. The client
// receives on both paths on one thread, so a scope guard is enough to attribute
// shard delivery, duplication and reordering to a path.
inline thread_local path_index current_receive_path = primary;

struct path_scope
{
    explicit path_scope(path_index p) :
            previous(current_receive_path)
    {
        current_receive_path = p;
    }
    ~path_scope()
    {
        current_receive_path = previous;
    }

    path_index previous;
};

// Receiver-side preference for its own uplink (tracking and friends). The
// receiver cannot measure one-way delay without an echo, so it uses what it can
// observe: how much of the stream each path is actually delivering, and whether
// a path has gone quiet. A path that carries nothing is not usable; the
// preferred path must stay clearly better for several samples before the uplink
// moves, and never moves while the current path is still delivering.
class receiver_selector
{
  public:
    struct config
    {
        uint64_t sample_interval_us = 50'000;
        // No arrival on a path for this long, while the other path is delivering,
        // means it is not carrying the stream.
        uint64_t quiet_us = 150'000;
        // The candidate must deliver this multiple of the current path's rate.
        double switch_ratio = 1.3;
        uint32_t confirm_samples = 2;
    };

    receiver_selector() = default;
    explicit receiver_selector(config cfg) :
            _cfg(cfg)
    {
    }

    void note_arrival(path_index p, uint64_t bytes, time_point now)
    {
        _bytes[p] += bytes;
        _last_arrival[p] = now;
    }

    // Called periodically (the feedback cadence is a natural fit).
    void note_sample(time_point now)
    {
        for (size_t p = 0; p < path_count; ++p)
        {
            const auto elapsed = uint64_t(std::max<int64_t>(1, (now - _sample_at[p]) / std::chrono::microseconds(1)));
            const uint64_t delta = _bytes[p] - _sample_bytes[p];
            const uint64_t rate = delta * 8'000'000ull / elapsed;
            _sample_bytes[p] = _bytes[p];
            _sample_at[p] = now;
            if (_rate_bps[p] == 0)
                _rate_bps[p] = rate;
            else
                _rate_bps[p] = uint64_t(double(_rate_bps[p]) * 0.7 + double(rate) * 0.3);

            const bool quiet = (now - _last_arrival[p]) >= std::chrono::microseconds(_cfg.quiet_us);
            if (quiet && _rate_bps[p] != 0)
                _rate_bps[p] = uint64_t(double(_rate_bps[p]) * 0.5);
        }

        const path_index current = _selected;
        const auto other = path_index(size_t(current) == 0 ? 1 : 0);
        if (_rate_bps[current] == 0)
        {
            // Nothing is arriving on the current path at all: take the other one
            // as soon as it delivers anything.
            if (_rate_bps[other] != 0)
                _selected = other;
            _streak = 0;
            return;
        }

        if (_rate_bps[other] > uint64_t(double(_rate_bps[current]) * _cfg.switch_ratio))
        {
            if (++_streak >= _cfg.confirm_samples)
            {
                _selected = other;
                _streak = 0;
            }
        }
        else
            _streak = 0;
    }

    path_index selected() const
    {
        return _selected;
    }

    uint64_t rate_bps(path_index p) const
    {
        return _rate_bps[p];
    }

  private:
    config _cfg;
    std::array<uint64_t, path_count> _bytes{};
    std::array<uint64_t, path_count> _sample_bytes{};
    std::array<uint64_t, path_count> _rate_bps{};
    std::array<time_point, path_count> _sample_at{clock::now(), clock::now()};
    std::array<time_point, path_count> _last_arrival{clock::now(), clock::now()};
    uint32_t _streak = 0;
    path_index _selected = primary;
};

} // namespace wivrn::multipath
