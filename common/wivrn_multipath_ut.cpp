// Standalone tests for the WiVRn multipath scheduler, receiver tracker and
// bounded shard cache. No WiVRn build dependency: compile directly with
//
//   g++ -std=c++20 -Wall -Wextra -Werror common/wivrn_multipath_ut.cpp -o /tmp/test-multipath
//
// and run the binary. Every case asserts a concrete numeric relationship rather
// than "it did not crash".

#include "wivrn_multipath.h"
#include "wivrn_multipath_endpoint.h"
#include "wivrn_shard_cache.h"

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <set>
#include <string>
#include <vector>

using namespace wivrn::multipath;
using namespace std::chrono_literals;

namespace
{

int failures = 0;
const char * current_case = "";

#define CHECK(cond)                                                                                                          \
    do                                                                                                                       \
    {                                                                                                                        \
        if (!(cond))                                                                                                         \
        {                                                                                                                    \
            ++failures;                                                                                                      \
            std::cout << "FAIL " << current_case << " at line " << __LINE__ << ": " << #cond << "\n";                         \
        }                                                                                                                    \
    } while (0)

#define CHECK_EQ(a, b)                                                                                                       \
    do                                                                                                                       \
    {                                                                                                                        \
        auto _va = (a);                                                                                                     \
        auto _vb = (b);                                                                                                      \
        if (_va != _vb)                                                                                                      \
        {                                                                                                                    \
            ++failures;                                                                                                      \
            std::cout << "FAIL " << current_case << " at line " << __LINE__ << ": " << #a << " == " << _va << ", expected "   \
                      << _vb << "\n";                                                                                        \
        }                                                                                                                    \
    } while (0)

struct named_case
{
    named_case(const char * name) :
            name(name)
    {
        current_case = name;
        std::cout << "== " << name << "\n";
    }
    const char * name;
};

const auto t0 = std::chrono::steady_clock::now();

auto at_us(int64_t us)
{
    return t0 + std::chrono::microseconds(us);
}

std::vector<scheduler::shard_info> make_shards(size_t count,
                                              uint64_t frame,
                                              uint64_t bytes = 1400,
                                              uint8_t stream = 0)
{
    std::vector<scheduler::shard_info> shards(count);
    for (size_t i = 0; i < count; ++i)
    {
        shards[i].stream_idx = stream;
        shards[i].frame_idx = frame;
        shards[i].shard_idx = uint16_t(i);
        shards[i].first = i == 0;
        shards[i].last = i + 1 == count;
        shards[i].wire_bytes = bytes;
    }
    return shards;
}

// Every index handed to schedule() must appear exactly once across the plan,
// plus duplicates where duplication is expected.
std::multiset<uint16_t> plan_indices(const scheduler::plan & p)
{
    std::multiset<uint16_t> all;
    for (auto & v: p.shards)
        for (auto i: v)
            all.insert(i);
    return all;
}

void set_capacity_from_delivery(scheduler & sched,
                               uint64_t bytes_per_interval,
                               uint64_t interval_us,
                               int intervals,
                               path_index p = primary)
{
    // Seed the feedback state first, then feed the requested number of intervals.
    feedback fb;
    fb.seq = 1;
    fb.paths[p].delivered_bytes = 0;
    sched.note_feedback(fb, t0);

    uint64_t delivered = 0;
    for (int i = 0; i < intervals; ++i)
    {
        delivered += bytes_per_interval;
        fb.seq = uint64_t(i + 2);
        fb.paths[p].delivered_bytes = delivered;
        fb.paths[p].delivered_shards = delivered / 1400;
        sched.note_feedback(fb, at_us(int64_t(i + 1) * int64_t(interval_us)));
    }
}

void test_mode_off_is_single_link()
{
    named_case c("mode_off_is_single_link");
    config cfg;
    cfg.mode = mode::off;
    scheduler sched(cfg);
    sched.note_path_up(secondary);
    auto shards = make_shards(20, 100);
    auto p = sched.schedule(shards, t0);
    CHECK_EQ(p.shards[primary].size(), size_t(20));
    CHECK_EQ(p.shards[secondary].size(), size_t(0));
    CHECK_EQ(p.duplicated_bytes, uint64_t(0));
    CHECK(not sched.multipath_active());
}

void test_single_path_carries_everything()
{
    named_case c("single_path_carries_everything");
    scheduler sched; // adaptive by default
    CHECK(not sched.multipath_active());
    auto shards = make_shards(24, 7);
    auto p = sched.schedule(shards, t0);
    CHECK_EQ(p.shards[primary].size(), size_t(24));
    CHECK_EQ(p.shards[secondary].size(), size_t(0));

    // With only the secondary usable, it must take the entire stream.
    scheduler sched2;
    sched2.note_path_up(secondary);
    sched2.note_path_down(primary);
    auto p2 = sched2.schedule(shards, t0);
    CHECK_EQ(p2.shards[primary].size(), size_t(0));
    CHECK_EQ(p2.shards[secondary].size(), size_t(24));
}

void test_arrival_model_units()
{
    named_case c("arrival_model_units");
    config cfg;
    cfg.min_capacity_bps = 1;
    // This case pins the arrival arithmetic term by term; pacing has its own
    // cases below, and its charge would otherwise be folded into these sums.
    cfg.pacing_enabled = false;
    scheduler sched(cfg);
    sched.note_path_up(secondary, 100'000'000); // 100 Mbps
    // No latency samples yet: base projection is 500 us. Outstanding 1,250,000
    // bytes at 100 Mbps is exactly 100 ms = 100,000 us.
    sched.note_submitted(secondary, 1'250'000, t0);
    const uint64_t serialization_us = 1'400 * 8'000'000ull / 100'000'000; // 112 us
    CHECK_EQ(sched.projected_arrival_us(secondary, 0), uint64_t(100'000 + 500 + serialization_us));
    // One extra datagram of 1,250 bytes adds exactly 100 us.
    CHECK_EQ(sched.projected_arrival_us(secondary, 1'250), uint64_t(100'000 + 100 + 500 + serialization_us));
    // Primary has no capacity estimate seeded beyond the default.
    CHECK(sched.projected_arrival_us(primary, 0) > 0);
}

void test_aggregation_splits_across_paths()
{
    named_case c("aggregation_splits_across_paths");
    config cfg;
    cfg.duplication_budget_bytes = 0; // isolate allocation from duplication
    cfg.duplicate_control_shards = false;
    scheduler sched(cfg);
    sched.note_path_up(secondary, cfg.initial_capacity_bps);
    auto shards = make_shards(40, 1); // 40 x 1400 B
    auto p = sched.schedule(shards, t0);
    const size_t a = p.shards[primary].size();
    const size_t b = p.shards[secondary].size();
    CHECK_EQ(a + b, size_t(40));
    // Equal estimates must be shared out, not serialised onto one path.
    CHECK(a >= 14 && a <= 26);
    CHECK(std::abs(long(a) - long(b)) <= long(a) * 3 / 10);

    // A four times faster path must take the majority of the stream.
    scheduler sched2(cfg);
    sched2.note_path_up(secondary, 4 * cfg.initial_capacity_bps);
    auto p2 = sched2.schedule(shards, t0);
    CHECK(p2.shards[secondary].size() > p2.shards[primary].size() * 2);
}

void test_stall_diverts_immediately()
{
    named_case c("stall_diverts_immediately");
    config cfg;
    cfg.duplicate_control_shards = false;
    scheduler sched(cfg);
    sched.note_path_up(secondary);

    auto shards = make_shards(8, 1);
    sched.schedule(shards, t0); // spread over both paths
    const uint64_t capacity_before = sched.state(primary).est_capacity_bps;

    // Kernel refuses the datagrams on the primary path.
    sched.note_stall(primary, t0);
    CHECK_EQ(sched.state(primary).est_capacity_bps, capacity_before / 2);
    CHECK(not sched.state(primary).healthy);

    auto p = sched.schedule(shards, t0 + 1ms);
    CHECK_EQ(p.shards[primary].size(), size_t(0));
    CHECK_EQ(p.shards[secondary].size(), size_t(8));

    // The mirror image: a stalled secondary must not keep its share.
    scheduler sched2(cfg);
    sched2.note_path_up(secondary);
    sched2.note_stall(secondary, t0);
    auto p2 = sched2.schedule(shards, t0);
    CHECK_EQ(p2.shards[secondary].size(), size_t(0));
    CHECK_EQ(p2.shards[primary].size(), size_t(8));
}

void test_recovery_is_gradual()
{
    named_case c("recovery_is_gradual");
    config cfg;
    cfg.stall_us = 8'000;
    scheduler sched(cfg);
    sched.note_path_up(secondary);
    sched.note_stall(primary, t0);
    CHECK(not sched.state(primary).healthy);

    // First feedback seeds the delivery baseline and does not count as clean.
    auto feed = [&](uint64_t seq, uint64_t delivered_bytes, uint64_t when_us) {
        feedback fb;
        fb.seq = seq;
        fb.paths[primary].delivered_bytes = delivered_bytes;
        fb.paths[primary].delivered_shards = delivered_bytes / 1400;
        fb.paths[secondary].delivered_bytes = delivered_bytes;
        sched.note_feedback(fb, at_us(int64_t(when_us)));
    };

    feed(1, 10'000, 1'000);
    CHECK(not sched.state(primary).healthy);
    feed(2, 20'000, 2'000);
    CHECK(not sched.state(primary).healthy);
    feed(3, 30'000, 3'000);
    CHECK(not sched.state(primary).healthy);
    // The third clean progress sample heals it: no earlier.
    feed(4, 40'000, 4'000);
    CHECK(sched.state(primary).healthy);

    // A stall must never require more than one sample to take effect.
    sched.note_stall(primary, at_us(6'000));
    CHECK(not sched.state(primary).healthy);
}

void test_stalled_path_detected_from_feedback()
{
    named_case c("stalled_path_detected_from_feedback");
    config cfg;
    cfg.stall_us = 8'000;
    scheduler sched(cfg);
    sched.note_path_up(secondary);
    sched.note_submitted(primary, 100'000, t0);

    feedback seed;
    seed.seq = 1;
    sched.note_feedback(seed, at_us(0));

    feedback fb;
    fb.seq = 2;
    fb.paths[primary].delivered_bytes = 0; // no progress
    sched.note_feedback(fb, at_us(9'000)); // beyond stall_us
    CHECK(not sched.state(primary).healthy);
    CHECK(sched.state(primary).stall_events >= 1);

    // No outstanding bytes is not a stall: the sender simply has nothing queued.
    scheduler sched2(cfg);
    sched2.note_submitted(primary, 10'000, t0);
    feedback s2;
    s2.seq = 1;
    s2.paths[primary].delivered_bytes = 10'000;
    sched2.note_feedback(s2, at_us(0));
    feedback f2;
    f2.seq = 2;
    f2.paths[primary].delivered_bytes = 10'000;
    sched2.note_feedback(f2, at_us(20'000));
    CHECK(sched2.state(primary).healthy);
}

void test_lost_shards_stop_counting_as_queue()
{
    named_case c("lost_shards_stop_counting_as_queue");
    config cfg;
    cfg.stall_us = 8'000;
    scheduler sched(cfg);

    // The kernel accepted 1 MB of frame 10 on the primary; the receiver never
    // credited any of it.
    sched.note_submitted(primary, 1'000'000, t0);
    sched.note_frame_bytes(primary, 10, 1'000'000);
    CHECK_EQ(sched.outstanding_bytes(primary), uint64_t(1'000'000));

    feedback seed;
    seed.seq = 1;
    sched.note_feedback(seed, t0);

    // The receiver has since completed frame 12: those shards are gone, not
    // queued, and must stop being charged to the path.
    feedback fb;
    fb.seq = 2;
    fb.paths[primary].delivered_bytes = 0;
    fb.paths[primary].has_last_frame = true;
    fb.paths[primary].last_frame_idx = 12;
    sched.note_feedback(fb, at_us(9'000));

    CHECK_EQ(sched.state(primary).retired_bytes, uint64_t(1'000'000));
    CHECK_EQ(sched.outstanding_bytes(primary), uint64_t(0));
    // Nothing in flight is not a stall, so a starved path is not punished for it.
    CHECK(sched.state(primary).healthy);
    // Retirement is not delivery: no rate may be invented from it.
    CHECK_EQ(sched.state(primary).delivered_rate_bps, uint64_t(0));
}

void test_starved_path_climbs_back_once_retired()
{
    named_case c("starved_path_climbs_back_once_retired");
    config cfg;
    cfg.initial_capacity_bps = 1'000'000;
    cfg.min_capacity_bps = 1'000'000;
    cfg.capacity_rise = 0.10;
    scheduler sched(cfg);

    // A stall takes an abandoned path to the capacity floor, where the phantom
    // queue used to pin it: nothing was credited, so nothing could ever rise.
    sched.note_submitted(primary, 100'000, t0);
    sched.note_frame_bytes(primary, 1, 100'000);
    sched.note_stall(primary, t0);
    const uint64_t floor = sched.state(primary).est_capacity_bps;
    CHECK_EQ(floor, cfg.min_capacity_bps);

    feedback seed;
    seed.seq = 1;
    sched.note_feedback(seed, t0);

    // A token share (10 kB per 25 ms = 3.2 Mbps) with the frame window moving
    // forward must raise the estimate again, bounded by capacity_rise.
    uint64_t delivered = 0;
    uint64_t previous = floor;
    for (int i = 0; i < 5; ++i)
    {
        delivered += 10'000;
        sched.note_submitted(primary, 10'000, at_us(int64_t(i + 1) * 25'000));
        sched.note_frame_bytes(primary, uint64_t(i + 2), 10'000);
        feedback fb;
        fb.seq = uint64_t(i + 2);
        fb.paths[primary].delivered_bytes = delivered;
        fb.paths[primary].has_last_frame = true;
        fb.paths[primary].last_frame_idx = uint64_t(i + 2);
        sched.note_feedback(fb, at_us(int64_t(i + 2) * 25'000));
        const uint64_t cap = sched.state(primary).est_capacity_bps;
        CHECK(cap > previous);
        CHECK(cap <= previous + previous / 9); // +10% per sample, rounding slack
        previous = cap;
    }
    // The queue it is charged for stays small, which is what lets it win work again.
    CHECK(sched.outstanding_bytes(primary) <= 10'000);
}

void test_abandoned_path_recovers_without_traffic()
{
    named_case c("abandoned_path_recovers_without_traffic");
    config cfg;
    cfg.initial_capacity_bps = 300'000'000;
    cfg.min_capacity_bps = 1'000'000;
    cfg.capacity_rise = 0.10;
    cfg.stall_us = 8'000;
    cfg.jitter_threshold_us = 4'000;
    scheduler sched(cfg);
    sched.note_path_up(secondary);

    feedback seed;
    seed.seq = 1;
    sched.note_feedback(seed, t0);

    // A queue drain: a 300 ms turnaround followed by a 1 ms one, which leaves a
    // jitter far above the threshold and marks the path degraded. The scheduler
    // then stops feeding it, so no further sample ever arrives.
    sched.note_frame_submitted(10, secondary, at_us(0));
    feedback first;
    first.seq = 2;
    first.paths[secondary].delivered_bytes = 100'000;
    first.paths[secondary].has_last_frame = true;
    first.paths[secondary].last_frame_idx = 10;
    sched.note_feedback(first, at_us(300'000));

    sched.note_frame_submitted(11, secondary, at_us(400'000));
    feedback second;
    second.seq = 3;
    second.paths[secondary].delivered_bytes = 200'000;
    second.paths[secondary].has_last_frame = true;
    second.paths[secondary].last_frame_idx = 11;
    sched.note_feedback(second, at_us(401'000));

    CHECK(sched.state(secondary).jitter_ewma_us >= cfg.jitter_threshold_us);
    CHECK(not sched.state(secondary).healthy);
    const uint64_t degraded_capacity = sched.state(secondary).est_capacity_bps;
    CHECK(degraded_capacity < cfg.initial_capacity_bps);
    CHECK(degraded_capacity > cfg.min_capacity_bps);

    // Quiet intervals with no delivery at all: the penalties must decay and the
    // estimate must start climbing again, in bounded time.
    int intervals = 0;
    bool healed = false;
    for (; intervals < 40; ++intervals)
    {
        feedback quiet;
        quiet.seq = uint64_t(intervals + 4);
        quiet.paths[secondary].delivered_bytes = 200'000;
        sched.note_feedback(quiet, at_us(500'000 + int64_t(intervals) * 25'000));
        if (sched.state(secondary).healthy)
        {
            healed = true;
            break;
        }
    }
    CHECK(healed);
    CHECK(intervals <= 25); // <= about 0.6 s of feedback at the default cadence
    CHECK(sched.state(secondary).jitter_ewma_us <= cfg.stall_us / 8);
    CHECK(sched.state(secondary).est_capacity_bps > degraded_capacity);
}

void test_blind_recovery_is_capped()
{
    named_case c("blind_recovery_is_capped");
    config cfg;
    cfg.initial_capacity_bps = 150'000'000;
    cfg.min_capacity_bps = 1'000'000;
    cfg.capacity_rise = 0.10;
    scheduler sched(cfg);
    sched.note_path_up(secondary);

    // Stalls take the estimate to the floor, which is where an abandoned path
    // was pinned: with no delivery there was nothing to raise it.
    for (int i = 0; i < 12; ++i)
        sched.note_stall(secondary, at_us(int64_t(i) * 1'000));
    CHECK_EQ(sched.state(secondary).est_capacity_bps, cfg.min_capacity_bps);

    feedback seed;
    seed.seq = 1;
    sched.note_feedback(seed, t0);
    for (int i = 0; i < 400; ++i)
    {
        feedback quiet;
        quiet.seq = uint64_t(i + 2);
        sched.note_feedback(quiet, at_us(int64_t(i + 1) * 25'000));
    }
    // Recovery is gradual and stops at the conservative seed: unmeasured bytes
    // are never treated as more capacity than the configured ceiling.
    CHECK_EQ(sched.state(secondary).est_capacity_bps, cfg.initial_capacity_bps);
    CHECK(sched.state(secondary).healthy);
}

void test_delivery_sample_ends_blind_recovery()
{
    named_case c("delivery_sample_ends_blind_recovery");
    config cfg;
    scheduler sched(cfg);
    sched.note_path_up(secondary);
    sched.note_frame_submitted(7, secondary, t0);

    feedback seed;
    seed.seq = 1;
    sched.note_feedback(seed, t0);
    for (int i = 0; i < 12; ++i)
    {
        feedback quiet;
        quiet.seq = uint64_t(i + 2);
        sched.note_feedback(quiet, at_us(int64_t(i + 1) * 25'000));
    }
    CHECK(sched.state(secondary).blind_intervals >= 4);

    // A real measurement takes over from the blind rule on the next sample.
    feedback real;
    real.seq = 20;
    real.paths[secondary].delivered_bytes = 50'000;
    real.paths[secondary].has_last_frame = true;
    real.paths[secondary].last_frame_idx = 7;
    sched.note_feedback(real, at_us(400'000));
    CHECK_EQ(sched.state(secondary).blind_intervals, uint32_t(0));
    CHECK(sched.state(secondary).latency_ewma_us > 0);
}

void test_frame_accounting_is_bounded()
{
    named_case c("frame_accounting_is_bounded");
    config cfg;
    scheduler sched(cfg);

    // 200 frames of one datagram each, no feedback at all. Frames older than the
    // tracked window are retired when their slot is reused, so neither the
    // per-frame table nor the outstanding figure can grow without bound.
    for (uint64_t frame = 0; frame < 200; ++frame)
    {
        sched.note_submitted(primary, 1'400, t0);
        sched.note_frame_bytes(primary, frame, 1'400);
    }
    // 64 slots hold the newest 64 frames; the other 136 were retired on eviction.
    CHECK_EQ(sched.state(primary).retired_bytes, uint64_t(136 * 1'400));
    CHECK_EQ(sched.outstanding_bytes(primary), uint64_t(64 * 1'400));
}

void test_capacity_falls_fast_and_rises_slowly()
{
    named_case c("capacity_falls_fast_and_rises_slowly");
    config cfg;
    cfg.initial_capacity_bps = 150'000'000;
    cfg.capacity_fall = 0.45;
    cfg.capacity_rise = 0.10;
    scheduler sched(cfg);

    // Delivery at 30 Mbps (37'500 B every 10 ms).
    set_capacity_from_delivery(sched, 37'500, 10'000, 3);
    const uint64_t after_fall = sched.state(primary).est_capacity_bps;
    CHECK(after_fall < 150'000'000 / 2);
    CHECK(after_fall > 30'000'000);

    // Delivery at 300 Mbps (375'000 B every 10 ms): each sample may raise the
    // estimate by at most capacity_rise.
    uint64_t previous = after_fall;
    feedback fb;
    fb.paths[primary].delivered_bytes = 3 * 37'500;
    uint64_t delivered = fb.paths[primary].delivered_bytes;
    for (int i = 0; i < 4; ++i)
    {
        delivered += 375'000;
        fb.seq = uint64_t(i + 5);
        fb.paths[primary].delivered_bytes = delivered;
        sched.note_feedback(fb, at_us(int64_t(4 + i) * 10'000));
        const uint64_t now_cap = sched.state(primary).est_capacity_bps;
        CHECK(now_cap > previous);
        CHECK(now_cap <= previous + previous / 9); // <= +10% with rounding slack
        previous = now_cap;
    }
}

void test_excessive_jitter_marks_path_degraded()
{
    named_case c("excessive_jitter_marks_path_degraded");
    config cfg;
    cfg.jitter_threshold_us = 4'000;
    scheduler sched(cfg);

    // Alternating delivery turnaround of 100 us and 9'000 us on the primary.
    sched.note_frame_submitted(50, primary, t0);
    for (int i = 0; i < 12; ++i)
    {
        const uint64_t frame = 50 + uint64_t(i);
        sched.note_frame_submitted(frame, primary, t0);
        feedback fb;
        fb.seq = uint64_t(i + 1);
        fb.paths[primary].delivered_bytes = (i + 1) * 40'000;
        fb.paths[primary].has_last_frame = true;
        fb.paths[primary].last_frame_idx = frame;
        sched.note_feedback(fb, t0 + std::chrono::microseconds(i % 2 ? 9'000 : 100) + std::chrono::seconds(0));
    }
    CHECK(sched.state(primary).jitter_ewma_us >= cfg.jitter_threshold_us);
    CHECK(not sched.state(primary).healthy);
}

void test_duplicate_feedback_is_ignored()
{
    named_case c("duplicate_feedback_is_ignored");
    scheduler sched;
    feedback fb;
    fb.seq = 5;
    fb.paths[primary].delivered_bytes = 100'000;
    sched.note_feedback(fb, at_us(0));
    const uint64_t cap = sched.state(primary).est_capacity_bps;
    const auto last = sched.state(primary).last_feedback;

    fb.seq = 5; // retransmitted on the control channel
    fb.paths[primary].delivered_bytes = 0;
    sched.note_feedback(fb, at_us(100'000));
    CHECK_EQ(sched.state(primary).est_capacity_bps, cap);
    CHECK(sched.state(primary).last_feedback == last);
}

void test_deadline_aware_duplication()
{
    named_case c("deadline_aware_duplication");
    config cfg;
    cfg.duplication_budget_bytes = 100'000;
    cfg.target_deadline_us = 8'000;
    scheduler sched(cfg);
    sched.note_path_up(secondary);

    auto shards = make_shards(8, 10);

    // Comfortable deadline: only the control shards (first/last) are duplicated.
    sched.note_frame_deadline(0, 10, at_us(8'000));
    auto roomy = sched.schedule(shards, t0);
    CHECK_EQ(roomy.duplicated_bytes, uint64_t(2 * 1400));
    CHECK_EQ(roomy.shards[primary].size() + roomy.shards[secondary].size(), size_t(10));

    // Deadline at risk: every shard is duplicated.
    auto tight_shards = make_shards(8, 11);
    scheduler sched2(cfg);
    sched2.note_path_up(secondary);
    sched2.note_frame_deadline(0, 11, at_us(1'000));
    auto tight = sched2.schedule(tight_shards, t0);
    CHECK_EQ(tight.duplicated_bytes, uint64_t(8 * 1400));
    for (size_t i = 0; i < 8; ++i)
    {
        size_t copies = 0;
        for (auto & v: tight.shards)
            for (auto idx: v)
                if (idx == i)
                    ++copies;
        CHECK_EQ(copies, size_t(2));
    }

    // Budget bounds the extra bytes even when everything is at risk.
    auto bounded_shards = make_shards(8, 12);
    scheduler sched3(cfg);
    sched3.mutable_config().duplication_budget_bytes = 3'000;
    sched3.note_path_up(secondary);
    sched3.note_frame_deadline(0, 12, at_us(1'000));
    auto bounded = sched3.schedule(bounded_shards, t0);
    CHECK(bounded.duplicated_bytes <= 3'000 + 1'400);
    CHECK(bounded.duplicated_bytes >= 1'400);
}

void test_congestion_guard_stops_duplication()
{
    named_case c("congestion_guard_stops_duplication");
    config cfg;
    cfg.duplication_budget_bytes = 100'000;
    cfg.duplication_congestion_limit = 0.6;
    scheduler sched(cfg);
    sched.note_path_up(secondary);
    sched.note_frame_deadline(0, 20, at_us(1'000)); // at risk

    auto shards = make_shards(6, 20);
    auto before = sched.schedule(shards, t0);
    CHECK_EQ(before.duplicated_bytes, uint64_t(6 * 1400));

    // Push the offered rate above 60% of the aggregate estimate (2 x 150 Mbps),
    // i.e. above 180 Mbps: 23'437'500 bytes in one second.
    scheduler sched2(cfg);
    sched2.note_path_up(secondary);
    sched2.note_frame_deadline(0, 20, at_us(1'000));
    sched2.note_submitted(primary, 30'000'000, t0 - 1ms);
    auto congested = sched2.schedule(shards, t0 + 1ms);
    CHECK_EQ(congested.duplicated_bytes, uint64_t(0));
}

void test_full_redundancy_control()
{
    named_case c("full_redundancy_control");
    config cfg;
    cfg.mode = mode::full_redundancy;
    scheduler sched(cfg);
    sched.note_path_up(secondary);
    auto shards = make_shards(16, 33);
    auto p = sched.schedule(shards, t0);
    CHECK_EQ(p.shards[primary].size(), size_t(16));
    CHECK_EQ(p.shards[secondary].size(), size_t(16));
    CHECK_EQ(p.duplicated_bytes, uint64_t(16 * 1400));
    auto all = plan_indices(p);
    for (size_t i = 0; i < 16; ++i)
        CHECK_EQ(all.count(uint16_t(i)), size_t(2));
}

void test_fixed_split_control()
{
    named_case c("fixed_split_control");
    config cfg;
    cfg.mode = mode::fixed_split;
    cfg.duplicate_control_shards = false;
    scheduler sched(cfg);
    sched.note_path_up(secondary);
    auto shards = make_shards(20, 44);
    auto p = sched.schedule(shards, t0);
    CHECK_EQ(p.shards[primary].size(), size_t(10));
    CHECK_EQ(p.shards[secondary].size(), size_t(10));
    CHECK_EQ(p.duplicated_bytes, uint64_t(0));
    // Static allocation ignores path state: a degraded path keeps its half.
    sched.note_stall(primary, t0);
    auto p2 = sched.schedule(shards, t0 + 1ms);
    CHECK_EQ(p2.shards[primary].size(), size_t(10));
}

void test_uplink_steering_switches_with_hysteresis()
{
    named_case c("uplink_steering_switches_with_hysteresis");
    config cfg;
    cfg.uplink_confirm_samples = 2;
    scheduler sched(cfg);
    sched.note_path_up(secondary);
    CHECK_EQ(sched.uplink_path().has_value(), true);
    CHECK_EQ(*sched.uplink_path(), primary);

    // Secondary four times faster: after two confirming samples the uplink moves.
    sched.note_path_up(secondary, 600'000'000);
    feedback fb;
    fb.seq = 1;
    sched.note_feedback(fb, at_us(0));
    // The first interval where the alternative is better is not enough ...
    fb.seq = 2;
    fb.paths[primary].delivered_bytes = 10'000;
    sched.note_feedback(fb, at_us(1'000));
    CHECK_EQ(*sched.uplink_path(), secondary);
    // ... and a single better interval after a worse one does not switch back.
    fb.seq = 3;
    fb.paths[primary].delivered_bytes = 30'000;
    sched.note_feedback(fb, at_us(2'000));
    CHECK_EQ(*sched.uplink_path(), secondary);

    // With steering disabled the uplink never moves.
    config off = cfg;
    off.uplink_steering = false;
    scheduler sched2(off);
    sched2.note_path_up(secondary, 600'000'000);
    feedback f2;
    f2.seq = 1;
    sched2.note_feedback(f2, at_us(0));
    f2.seq = 2;
    f2.paths[primary].delivered_bytes = 10'000;
    sched2.note_feedback(f2, at_us(1'000));
    CHECK(not sched2.uplink_path().has_value());
}

void test_retransmit_budget()
{
    named_case c("retransmit_budget");
    config cfg;
    cfg.retransmit_budget_bytes_per_s = 3'000;
    scheduler sched(cfg);
    sched.note_path_up(secondary);
    CHECK(sched.retransmit_allowed(1'400, t0));
    CHECK(sched.retransmit_allowed(1'400, t0));
    CHECK(not sched.retransmit_allowed(1'400, t0)); // budget exhausted in window
    CHECK(sched.retransmit_allowed(1'400, t0 + 1s));

    // Single link: no retransmission without a second path.
    scheduler single(cfg);
    CHECK(not single.retransmit_allowed(1'400, t0));
}

void test_shard_cache_bounds()
{
    named_case c("shard_cache_bounds");
    config cfg;
    cfg.shard_cache_bytes = 8'192;
    cfg.shard_cache_frames = 4;
    shard_cache cache(cfg);

    std::vector<uint8_t> payload(1'024, 0xAB);
    // Many accepted frames: the frame window and byte budget must both hold.
    for (uint64_t frame = 0; frame < 40; ++frame)
        CHECK(cache.store({0, frame, 0}, payload, true));
    CHECK(cache.bytes() <= cfg.shard_cache_bytes);
    CHECK(cache.entries() <= size_t(cfg.shard_cache_frames));
    CHECK(not cache.has_pending());

    // Accepted shards inside the window are retransmit candidates.
    nack n;
    n.stream_idx = 0;
    n.frame_idx = 39;
    n.first_missing = 0;
    n.described = 1;
    n.bitmap = 1;
    CHECK_EQ(cache.missing(n).size(), size_t(1));

    // Pending shards are never dropped silently, and their growth is bounded by
    // the store() contract: the caller must flush once the budget is full.
    config cfg2;
    cfg2.shard_cache_bytes = 4'096;
    cfg2.shard_cache_frames = 64;
    shard_cache pending_cache(cfg2);
    int stored = 0;
    bool overflow = false;
    for (; stored < 20; ++stored)
        if (not pending_cache.store({0, uint64_t(stored), 0}, payload, false))
        {
            overflow = true;
            break;
        }
    CHECK(overflow);
    CHECK_EQ(stored, 4);
    CHECK_EQ(pending_cache.pending_bytes(), size_t(4'096));
    auto pending = pending_cache.pending();
    CHECK_EQ(pending.size(), size_t(4));
    CHECK_EQ(pending.front()->key.frame_idx, uint64_t(0)); // oldest first

    // Flushing them (kernel acceptance) releases the budget.
    for (const auto * e: pending)
        pending_cache.mark_accepted({e->key.stream_idx, e->key.frame_idx, e->key.shard_idx});
    CHECK(not pending_cache.has_pending());
    CHECK(pending_cache.store({0, 100, 0}, payload, false));

    // Retired frames release everything, pending included.
    shard_cache retire(cfg2);
    CHECK(retire.store({0, 10, 0}, payload, false));
    CHECK(retire.store({0, 11, 0}, payload, false));
    retire.note_frame_retired(80);
    CHECK_EQ(retire.entries(), size_t(0));
    CHECK_EQ(retire.bytes(), size_t(0));
}

void test_receiver_tracker_accounting()
{
    named_case c("receiver_tracker_accounting");
    delivery_tracker tracker;

    CHECK(tracker.record(primary, 1'400, false, false, 10) == delivery_tracker::outcome::accepted);
    // First-arrival deduplication: the second copy is a duplicate, not delivery.
    CHECK(tracker.record(secondary, 1'400, true, false, 10) == delivery_tracker::outcome::duplicate);
    CHECK(tracker.record(primary, 1'400, false, true, 10) == delivery_tracker::outcome::reorder);

    // A partial frame is not a completion: only the shard carrying the frame
    // timing may produce the latency sample the sender subtracts its own
    // submission time from.
    CHECK(not tracker.counters(primary).has_last_frame);
    CHECK(tracker.record(secondary, 1'400, false, false, 11, true) == delivery_tracker::outcome::accepted);
    CHECK(tracker.counters(secondary).has_last_frame);
    CHECK_EQ(tracker.counters(secondary).last_frame_idx, uint64_t(11));
    CHECK(not tracker.counters(primary).has_last_frame);

    const auto & p = tracker.counters(primary);
    CHECK_EQ(p.delivered_shards, uint64_t(2));
    CHECK_EQ(p.delivered_bytes, uint64_t(2'800));
    CHECK_EQ(p.reorder_events, uint64_t(1));
    CHECK_EQ(tracker.counters(secondary).duplicate_shards, uint64_t(1));
    // One accepted shard was delivered on the secondary path (the completion of
    // frame 11); the duplicate of frame 10 there added nothing.
    CHECK_EQ(tracker.counters(secondary).delivered_bytes, uint64_t(1'400));

    tracker.note_frame_gap(primary, nack{0, 11, 3, 2, 0b1010});
    tracker.note_frame_complete(secondary, 12);
    auto fb = tracker.build_feedback(7);
    CHECK_EQ(fb.seq, uint64_t(7));
    CHECK_EQ(fb.nack_count, uint8_t(1));
    CHECK_EQ(fb.nacks[0].frame_idx, uint64_t(11));
    CHECK_EQ(fb.nacks[0].first_missing, uint16_t(3));
    CHECK_EQ(fb.nacks[0].bitmap, uint64_t(0b1010));
    CHECK(fb.paths[secondary].has_last_frame);
    CHECK_EQ(fb.paths[secondary].last_frame_idx, uint64_t(12));

    // Completing a frame clears its gap report: no stale NACKs.
    tracker.note_frame_gap(primary, nack{0, 12, 0, 1, 1});
    tracker.note_frame_complete(primary, 12);
    auto fb2 = tracker.build_feedback(8);
    CHECK_EQ(fb2.nack_count, uint8_t(0));
}

void test_config_environment()
{
    named_case c("config_environment");
    setenv("WIVRN_MULTIPATH", "fixed-split", 1);
    setenv("WIVRN_MULTIPATH_DEADLINE_US", "5000", 1);
    setenv("WIVRN_MULTIPATH_INITIAL_MBPS", "300", 1);
    auto cfg = config::from_env();
    CHECK(cfg.mode == mode::fixed_split);
    CHECK_EQ(cfg.target_deadline_us, uint64_t(5'000));
    CHECK_EQ(cfg.initial_capacity_bps, uint64_t(300'000'000));
    unsetenv("WIVRN_MULTIPATH");
    unsetenv("WIVRN_MULTIPATH_DEADLINE_US");
    unsetenv("WIVRN_MULTIPATH_INITIAL_MBPS");

    setenv("WIVRN_MULTIPATH_DEADLINE_US", "abc", 1);
    bool threw = false;
    try
    {
        auto c = config::from_env();
        (void)c;
    }
    catch (const std::exception &)
    {
        threw = true;
    }
    CHECK(threw);
    unsetenv("WIVRN_MULTIPATH_DEADLINE_US");

    setenv("WIVRN_MULTIPATH_CAPACITY_FALL", "1.5", 1);
    threw = false;
    try
    {
        auto c = config::from_env();
        (void)c;
    }
    catch (const std::exception &)
    {
        threw = true;
    }
    CHECK(threw);
    unsetenv("WIVRN_MULTIPATH_CAPACITY_FALL");

    setenv("WIVRN_MULTIPATH", "nonsense", 1);
    threw = false;
    try
    {
        auto c = config::from_env();
        (void)c;
    }
    catch (const std::exception &)
    {
        threw = true;
    }
    CHECK(threw);
    unsetenv("WIVRN_MULTIPATH");

    setenv("WIVRN_MULTIPATH_LOG_MS", "250", 1);
    auto logged = config::from_env();
    CHECK_EQ(logged.log_interval_ms, uint64_t(250));
    unsetenv("WIVRN_MULTIPATH_LOG_MS");

    setenv("WIVRN_MULTIPATH_LOG_MS", "-1", 1);
    threw = false;
    try
    {
        auto c = config::from_env();
        (void)c;
    }
    catch (const std::exception &)
    {
        threw = true;
    }
    CHECK(threw);
    unsetenv("WIVRN_MULTIPATH_LOG_MS");

    setenv("WIVRN_MULTIPATH_PACING", "0", 1);
    setenv("WIVRN_MULTIPATH_PACING_WINDOW_US", "2000", 1);
    setenv("WIVRN_MULTIPATH_PACING_GAIN_PCT", "75", 1);
    setenv("WIVRN_MULTIPATH_PACING_MAX_DEBT_US", "30000", 1);
    auto paced = config::from_env();
    CHECK(not paced.pacing_enabled);
    CHECK_EQ(paced.pacing_window_us, uint64_t(2'000));
    CHECK_EQ(paced.pacing_gain_pct, uint64_t(75));
    CHECK_EQ(paced.pacing_max_debt_us, uint64_t(30'000));
    unsetenv("WIVRN_MULTIPATH_PACING");
    unsetenv("WIVRN_MULTIPATH_PACING_WINDOW_US");
    unsetenv("WIVRN_MULTIPATH_PACING_GAIN_PCT");
    unsetenv("WIVRN_MULTIPATH_PACING_MAX_DEBT_US");

    setenv("WIVRN_MULTIPATH_QUEUE_DROP_FACTOR", "1.5", 1);
    threw = false;
    try
    {
        auto c2 = config::from_env();
        (void)c2;
    }
    catch (const std::exception &)
    {
        threw = true;
    }
    CHECK(threw);
    unsetenv("WIVRN_MULTIPATH_QUEUE_DROP_FACTOR");

    setenv("WIVRN_MULTIPATH_TX_IFACES", "enp19s0f4u1,enp14s0", 1);
    auto queues = config::from_env();
    CHECK_EQ(queues.tx_ifaces, std::string("enp19s0f4u1,enp14s0"));
    CHECK(queues.queue_feedback_enabled);
    unsetenv("WIVRN_MULTIPATH_TX_IFACES");

    setenv("WIVRN_MULTIPATH_PACING_GAIN_PCT", "150", 1);
    threw = false;
    try
    {
        auto c2 = config::from_env();
        (void)c2;
    }
    catch (const std::exception &)
    {
        threw = true;
    }
    CHECK(threw);
    unsetenv("WIVRN_MULTIPATH_PACING_GAIN_PCT");

    auto defaults = config::from_env();
    CHECK(defaults.mode == mode::adaptive);
    CHECK_EQ(defaults.log_interval_ms, uint64_t(1000));
    // Pacing ships off after the first matched comparison measured it, and the
    // knob has to turn it on regardless.
    CHECK(not defaults.pacing_enabled);
    CHECK(defaults.queue_feedback_enabled);
    setenv("WIVRN_MULTIPATH_PACING", "1", 1);
    CHECK(config::from_env().pacing_enabled);
    unsetenv("WIVRN_MULTIPATH_PACING");
    CHECK_EQ(defaults.pacing_gain_pct, uint64_t(90));
}

void test_path_up_down_transitions()
{
    named_case c("path_up_down_transitions");
    scheduler sched;
    sched.note_path_up(secondary);
    CHECK(sched.multipath_active());
    sched.note_path_down(secondary);
    CHECK(not sched.multipath_active());
    CHECK(not sched.uplink_path().has_value()); // single link: always the primary socket

    // Coming back up must reset the estimates rather than inherit a degraded state.
    sched.note_stall(secondary, t0);
    sched.note_path_up(secondary, 200'000'000);
    CHECK(sched.state(secondary).healthy);
    CHECK_EQ(sched.state(secondary).est_capacity_bps, uint64_t(200'000'000));
    CHECK_EQ(sched.state(secondary).jitter_ewma_us, uint64_t(0));
    CHECK(sched.multipath_active());
}

void test_endpoint_parsing_and_links()
{
    named_case c("endpoint_parsing_and_links");

    auto mapped = parse_address("10.86.200.234");
    CHECK(mapped.has_value());
    CHECK(IN6_IS_ADDR_V4MAPPED(&mapped->sin6_addr));
    CHECK_EQ(address_to_text(*mapped), std::string("10.86.200.234"));
    CHECK(not parse_address("not-an-address").has_value());
    CHECK(not parse_address("").has_value());

    auto v6 = parse_address("fd00::1");
    CHECK(v6.has_value());
    CHECK(not IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr));

    CHECK(same_link("10.86.200.233", "10.86.200.234", 29)); // both inside /29
    CHECK(same_link("10.86.200.233", "10.86.200.233", 32));
    CHECK(not same_link("10.86.200.233", "10.86.200.234", 31));
    CHECK(not same_link("10.86.200.233", "10.86.200.240", 29)); // outside the /29
    CHECK(not same_link("10.86.200.233", "192.168.1.135", 24));
    CHECK(not same_link("10.86.200.233", "192.168.1.135", 0));
    CHECK(not same_link("fd00::1", "10.86.200.1", 64)); // family mismatch
    CHECK(same_link("fd00::1", "fd00::dead:beef", 64));
    CHECK(not same_link("fd00::1", "fd01::1", 64));
    CHECK(not same_link("garbage", "10.86.200.1", 24));

    CHECK(interface_priority("usb0") < interface_priority("wlan0"));
    CHECK(interface_denied("lo"));
    CHECK(interface_denied("tailscale0"));
    CHECK(interface_denied("wlanap"));
    CHECK(interface_denied("br-10ec106c8eb1"));
    CHECK(not interface_denied("usb0"));
    CHECK(not interface_denied("wlan0"));
}

void test_secondary_endpoint_selection()
{
    named_case c("secondary_endpoint_selection");
    // The real topology of this test host: usb0 on a /29, wired LAN on a /24.
    std::vector<endpoint> server = {
            {"enp19s0f4u1", "10.86.200.234", 29, true},
            {"enp14s0", "192.168.1.168", 24, true},
    };

    endpoint offered_usb{"usb0", "10.86.200.233", 29, true};
    auto selected = select_secondary_server_endpoint(server, offered_usb, "192.168.1.168");
    CHECK(selected.has_value());
    CHECK_EQ(selected->address, std::string("10.86.200.234"));

    // An offer on the link already in use is not a second path.
    CHECK(not select_secondary_server_endpoint(server, offered_usb, "10.86.200.234").has_value());

    // An offer with no server address on its link is refused.
    endpoint offered_other{"wlan0", "10.35.78.99", 24, true};
    CHECK(not select_secondary_server_endpoint(server, offered_other, "192.168.1.168").has_value());

    // Malformed offers are refused rather than guessed at.
    endpoint empty{"wlan0", "", 0, true};
    CHECK(not select_secondary_server_endpoint(server, empty, "192.168.1.168").has_value());
    endpoint no_prefix{"wlan0", "10.86.200.233", 0, true};
    CHECK(not select_secondary_server_endpoint(server, no_prefix, "192.168.1.168").has_value());
}

void test_endpoint_enumeration()
{
    named_case c("endpoint_enumeration");
    const auto endpoints = enumerate_endpoints();
    // Enumeration must not throw and must only report usable, non-denied interfaces.
    for (const auto & e: endpoints)
    {
        CHECK(!e.interface_name.empty());
        CHECK(parse_address(e.address).has_value());
        CHECK(e.prefix_length >= 1 && e.prefix_length <= 128);
        CHECK(!interface_denied(e.interface_name));
        CHECK(same_link(e.address, e.address, e.prefix_length));
    }
    // Preference order must put wired/USB naming ahead of the rest.
    for (size_t i = 1; i < endpoints.size(); ++i)
        CHECK(interface_priority(endpoints[i - 1].interface_name) <= interface_priority(endpoints[i].interface_name));
}

void test_sample_window_percentiles()
{
    named_case c("sample_window_percentiles");
    sample_window w;
    CHECK_EQ(w.percentile().count, uint64_t(0));

    // More samples than the window holds: only the newest ones count, so the
    // memory is bounded and the percentiles describe recent behaviour.
    for (uint64_t i = 1; i <= 1000; ++i)
        w.note(i);
    const auto s = w.percentile();
    CHECK_EQ(s.count, uint64_t(sample_window::capacity));
    // Window holds 489..1000; nearest-rank index round(q*(n-1)) over it.
    CHECK_EQ(s.p50, uint64_t(489 + 256));
    CHECK_EQ(s.p95, uint64_t(489 + 485));
    CHECK_EQ(s.p99, uint64_t(489 + 506));
    CHECK_EQ(s.max, uint64_t(1000));

    w.clear();
    CHECK_EQ(w.percentile().count, uint64_t(0));
}

void test_receiver_measures_assembly_spread()
{
    named_case c("receiver_measures_assembly_spread");
    delivery_tracker tracker;
    tracker.set_deadline_threshold_us(8'000);

    // Frame 7 completes 5 ms after its first shard: inside the target.
    tracker.record(primary, 1400, false, false, 7, false, at_us(0));
    tracker.record(secondary, 1400, false, false, 7, false, at_us(3'000));
    tracker.record(primary, 1400, false, true, 7, true, at_us(5'000));

    // Frame 8 takes 20 ms to assemble: a deadline miss by the transport's own
    // target, and the reordering it needed is counted on the path that brought
    // the completing shard.
    tracker.record(primary, 1400, false, false, 8, false, at_us(10'000));
    tracker.record(secondary, 1400, false, false, 8, false, at_us(25'000));
    tracker.record(secondary, 1400, false, true, 8, true, at_us(30'000));

    auto stats = tracker.spread_stats();
    CHECK_EQ(stats.spread_frames, uint64_t(2));
    CHECK_EQ(stats.late_frames, uint64_t(1));
    CHECK_EQ(stats.spread.max, uint64_t(20'000));
    CHECK_EQ(stats.spread.count, uint64_t(2));

    // The client also calls note_frame_complete when the assembled frame has no
    // gap; that must not sample the same completion twice.
    tracker.note_frame_complete(secondary, 8, at_us(31'000));
    CHECK_EQ(tracker.spread_stats().spread_frames, uint64_t(2));

    // A duplicate arriving after the frame is complete does not extend the
    // spread of a frame that is already sampled.
    tracker.record(primary, 1400, true, false, 8, false, at_us(80'000));
    CHECK_EQ(tracker.spread_stats().spread.max, uint64_t(20'000));

    // Without a receive time nothing is sampled, and nothing is invented.
    delivery_tracker blind;
    blind.record(primary, 1400, false, false, 1, true);
    CHECK_EQ(blind.spread_stats().spread_frames, uint64_t(0));
    CHECK_EQ(blind.spread_stats().spread.count, uint64_t(0));
}

void test_measured_submission_delay_is_separate_from_the_penalty()
{
    named_case c("measured_submission_delay_is_separate_from_the_penalty");
    config cfg;
    cfg.initial_capacity_bps = 100'000'000;
    scheduler sched(cfg);
    sched.note_path_up(secondary, cfg.initial_capacity_bps);

    sched.note_send_observed(primary, 120, at_us(0));
    sched.note_send_observed(primary, 300, at_us(2'000));

    const auto & s = sched.state(primary);
    const auto send = s.send_call_window.percentile();
    const auto gap = s.send_gap_window.percentile();
    CHECK_EQ(send.count, uint64_t(2));
    CHECK_EQ(send.max, uint64_t(300));
    // Only one interval is observable: the first submission has no predecessor.
    CHECK_EQ(gap.count, uint64_t(1));
    CHECK_EQ(gap.p50, uint64_t(2'000));
    // The pacing penalty stayed zero: nothing was submitted, so a reader can
    // see that a measured delay here did not come from pacing charging debt.
    CHECK_EQ(sched.pacing_penalty_us(primary), uint64_t(0));

    // Path up clears the windows, so a reopened path is not judged on samples
    // from before it went down.
    sched.note_path_up(primary, cfg.initial_capacity_bps);
    CHECK_EQ(sched.state(primary).send_call_window.percentile().count, uint64_t(0));
    CHECK_EQ(sched.state(primary).send_gap_window.percentile().count, uint64_t(0));
}

void test_feedback_deadline_verdict_is_counted()
{
    named_case c("feedback_deadline_verdict_is_counted");
    config cfg;
    scheduler sched(cfg);
    sched.note_path_up(secondary, cfg.initial_capacity_bps);

    // Frame 9 misses its deadline (due at 5 ms, completion reported at 10 ms);
    // frame 10 is reported while still inside its own.
    sched.note_frame_submitted(9, primary, at_us(0));
    sched.note_frame_deadline(0, 9, at_us(5'000));
    sched.note_frame_submitted(10, primary, at_us(6'000));
    sched.note_frame_deadline(0, 10, at_us(20'000));

    // The first feedback only seeds the path's reference counters, so the two
    // verdicts arrive with the second and third.
    feedback seed;
    seed.seq = 1;
    sched.note_feedback(seed, at_us(9'000));

    feedback fb;
    fb.seq = 2;
    fb.paths[0].has_last_frame = true;
    fb.paths[0].last_frame_idx = 9;
    sched.note_feedback(fb, at_us(10'000));

    feedback fb2;
    fb2.seq = 3;
    fb2.paths[0].has_last_frame = true;
    fb2.paths[0].last_frame_idx = 10;
    sched.note_feedback(fb2, at_us(11'000));

    const auto & s = sched.state(primary);
    CHECK_EQ(s.deadline_samples, uint64_t(2));
    CHECK_EQ(s.deadline_misses, uint64_t(1));
    // The sample itself is recorded as a distribution, not only as an EWMA.
    CHECK_EQ(s.latency_window.percentile().count, uint64_t(2));
    CHECK(s.latency_window.percentile().max >= 5'000);
    // A frame with no recorded deadline is not counted either way.
    feedback fb3;
    fb3.seq = 4;
    fb3.paths[0].has_last_frame = true;
    fb3.paths[0].last_frame_idx = 11;
    sched.note_feedback(fb3, at_us(12'000));
    CHECK_EQ(sched.state(primary).deadline_samples, uint64_t(2));
}

void test_state_line_reports_measured_distributions()
{
    named_case c("state_line_reports_measured_distributions");
    config cfg;
    scheduler sched(cfg);
    sched.note_path_up(secondary, cfg.initial_capacity_bps);
    sched.note_send_observed(primary, 90, at_us(0));
    const auto line = sched.state_line();
    for (const char * field: {"lat_p50=", "lat_p95=", "lat_p99=", "late_fb=", "send_p95=", "send_max=", "gap_p95="})
        CHECK(line.find(field) != std::string::npos);
}

void test_address_canonicalization()
{
    named_case c("address_canonicalization");
    // A dual-stack socket reports its own IPv4 address as `::ffff:a.b.c.d`,
    // while endpoint enumeration lists the same address as `a.b.c.d`. The
    // egress-queue probe compared those spellings as text and never resolved
    // the primary path's interface on the host, so matching must canonicalise.
    CHECK_EQ(canonical_address_text("::ffff:192.168.1.168"), std::string("192.168.1.168"));
    CHECK_EQ(canonical_address_text("192.168.1.168"), std::string("192.168.1.168"));
    CHECK_EQ(canonical_address_text("::ffff:10.86.200.234"), std::string("10.86.200.234"));
    // Canonical mapped text must carry no colon left, which is what makes the
    // endpoint-list spelling and the socket spelling one comparable key.
    CHECK(canonical_address_text("::ffff:10.86.200.234").find(':') == std::string::npos);
    {
        const auto mapped = parse_address("::ffff:192.168.1.168");
        const auto dotted = parse_address("192.168.1.168");
        CHECK(mapped.has_value());
        CHECK(dotted.has_value());
        CHECK(std::memcmp(&mapped->sin6_addr, &dotted->sin6_addr, sizeof(in6_addr)) == 0);
    }
    // Real IPv6 and unparsable text are left alone: nothing is invented here.
    CHECK_EQ(canonical_address_text("2001:db8::1"), std::string("2001:db8::1"));
    CHECK_EQ(canonical_address_text("fe80::1%wlan0"), std::string("fe80::1%wlan0"));
    CHECK_EQ(canonical_address_text("not an address"), std::string("not an address"));
}

void test_receiver_uplink_selection()
{
    named_case c("receiver_uplink_selection");
    receiver_selector::config cfg;
    cfg.confirm_samples = 2;
    cfg.switch_ratio = 1.3;
    cfg.quiet_us = 150'000;
    receiver_selector selector(cfg);
    CHECK_EQ(selector.selected(), primary);

    // Secondary carries eight times as much of the stream.
    auto feed = [&](uint64_t sample, uint64_t primary_bytes, uint64_t secondary_bytes) {
        const auto when = t0 + std::chrono::microseconds(20'000 * sample);
        if (primary_bytes)
            selector.note_arrival(primary, primary_bytes, when);
        if (secondary_bytes)
            selector.note_arrival(secondary, secondary_bytes, when);
        selector.note_sample(when);
    };

    feed(1, 2'000, 16'000);
    // One confirming sample is not enough.
    CHECK_EQ(selector.selected(), primary);
    feed(2, 2'000, 16'000);
    CHECK_EQ(selector.selected(), secondary);

    // A quiet path that stops delivering while the other keeps going loses the
    // uplink, and an equally good path does not take it.
    receiver_selector::config cfg2;
    cfg2.confirm_samples = 1;
    cfg2.quiet_us = 100'000;
    receiver_selector selector2(cfg2);
    for (uint64_t sample = 1; sample <= 10; ++sample)
    {
        selector2.note_arrival(primary, 5'000, t0 + std::chrono::microseconds(20'000 * sample));
        selector2.note_arrival(secondary, 5'000, t0 + std::chrono::microseconds(20'000 * sample));
        selector2.note_sample(t0 + std::chrono::microseconds(20'000 * sample));
    }
    CHECK_EQ(selector2.selected(), primary);

    // Primary goes silent: once it is quiet and the other is delivering, the
    // uplink moves immediately.
    for (uint64_t sample = 11; sample <= 20; ++sample)
    {
        selector2.note_arrival(secondary, 5'000, t0 + std::chrono::microseconds(20'000 * sample));
        selector2.note_sample(t0 + std::chrono::microseconds(20'000 * sample));
    }
    CHECK_EQ(selector2.selected(), secondary);
}


// Pacing: submission rate is bounded by the path's own capacity estimate, so a
// burst the receiver cannot yet account for costs the path wire time instead of
// disappearing into a socket buffer the driver then drops from.
void test_pacing_charges_bursts_and_pays_off()
{
    named_case c("pacing_charges_bursts_and_pays_off");
    config cfg;
    cfg.pacing_enabled = true; // off by default; this case is about the mechanism
    cfg.initial_capacity_bps = 100'000'000; // 12.5 MB/s at full gain
    cfg.pacing_gain_pct = 100;
    cfg.pacing_max_debt_us = 200'000;
    scheduler sched(cfg);
    sched.note_path_up(secondary, cfg.initial_capacity_bps);
    CHECK_EQ(sched.pacing_penalty_us(primary), uint64_t(0));

    // 1 MB on a 12.5 MB/s path is 80 ms of wire time, charged in full.
    sched.note_submitted(primary, 1'000'000, t0);
    CHECK_EQ(sched.state(primary).pace_debt_bytes, uint64_t(1'000'000));
    CHECK_EQ(sched.pacing_penalty_us(primary), uint64_t(80'000));

    // The estimate pays the debt off at the drain rate: half gone after 40 ms.
    sched.note_submitted(primary, 0, at_us(40'000));
    CHECK_EQ(sched.state(primary).pace_debt_bytes, uint64_t(500'000));
    CHECK_EQ(sched.pacing_penalty_us(primary), uint64_t(40'000));

    // Debt is capped, so a wildly wrong estimate costs bounded influence and
    // cannot write a path off for ever.
    scheduler burst(cfg);
    burst.note_path_up(secondary, cfg.initial_capacity_bps);
    burst.note_submitted(primary, 100'000'000, t0);
    const uint64_t cap_bytes = cfg.initial_capacity_bps * cfg.pacing_max_debt_us / 8'000'000ull;
    CHECK_EQ(burst.state(primary).pace_debt_bytes, cap_bytes);
    CHECK_EQ(burst.pacing_penalty_us(primary), cfg.pacing_max_debt_us);
}

void test_pacing_gain_sets_the_drain_rate()
{
    named_case c("pacing_gain_sets_the_drain_rate");
    config cfg;
    cfg.pacing_enabled = true;
    cfg.initial_capacity_bps = 100'000'000;
    cfg.pacing_max_debt_us = 200'000;
    std::array<uint64_t, 2> debts{};
    for (size_t i = 0; i < 2; ++i)
    {
        auto c2 = cfg;
        c2.pacing_gain_pct = i == 0 ? 100 : 50;
        scheduler sched(c2);
        sched.note_path_up(secondary, c2.initial_capacity_bps);
        sched.note_submitted(primary, 1'000'000, t0);
        sched.note_submitted(primary, 0, at_us(20'000));
        // 20 ms of a 100 Mbps path drains 250 kB; at half gain only 125 kB.
        debts[i] = sched.state(primary).pace_debt_bytes;
    }
    CHECK_EQ(debts[0], uint64_t(750'000));
    CHECK_EQ(debts[1], uint64_t(875'000));
}

void test_pacing_prices_a_queue_the_receiver_cannot_see()
{
    named_case c("pacing_prices_a_queue_the_receiver_cannot_see");
    config cfg;
    cfg.pacing_enabled = true;
    cfg.initial_capacity_bps = 100'000'000;
    cfg.pacing_max_debt_us = 200'000;
    cfg.duplication_budget_bytes = 0;
    cfg.duplicate_control_shards = false;

    auto retire_primary = [](scheduler & s)
    {
        feedback seed;
        seed.seq = 1;
        s.note_feedback(seed, t0);
        feedback fb;
        fb.seq = 2;
        fb.paths[primary].has_last_frame = true;
        fb.paths[primary].last_frame_idx = 12;
        s.note_feedback(fb, at_us(9'000));
    };

    scheduler sched(cfg);
    sched.note_path_up(secondary, cfg.initial_capacity_bps);
    // The kernel accepted 2 MB of frame 10 on the primary and the receiver has
    // moved past it, so the queue projection is empty.
    sched.note_submitted(primary, 2'000'000, t0);
    sched.note_frame_bytes(primary, 10, 2'000'000);
    retire_primary(sched);
    CHECK_EQ(sched.outstanding_bytes(primary), uint64_t(0));
    // Pacing still prices what was put on the wire: 2 MB at 100 Mbps is 160 ms.
    CHECK_EQ(sched.state(primary).pace_debt_bytes, uint64_t(2'000'000));
    CHECK_EQ(sched.pacing_penalty_us(primary), uint64_t(160'000));

    auto shards = make_shards(20, 20);
    auto p = sched.schedule(shards, at_us(9'000));
    // Nothing is withheld and nothing is dropped: every shard is still placed,
    // but a path behind its estimate loses the work to the other one.
    CHECK_EQ(p.shards[primary].size() + p.shards[secondary].size(), size_t(20));
    CHECK_EQ(p.shards[secondary].size(), size_t(20));
    CHECK_EQ(sched.state(primary).pace_steered, uint64_t(20));
    CHECK_EQ(sched.state(secondary).pace_steered, uint64_t(0));

    // With pacing off the same history keeps the allocation it had before.
    config off = cfg;
    off.pacing_enabled = false;
    scheduler plain(off);
    plain.note_path_up(secondary, off.initial_capacity_bps);
    plain.note_submitted(primary, 2'000'000, t0);
    plain.note_frame_bytes(primary, 10, 2'000'000);
    retire_primary(plain);
    CHECK_EQ(plain.state(primary).pace_debt_bytes, uint64_t(0));
    auto p2 = plain.schedule(shards, at_us(9'000));
    // Without pacing the two equal paths still share the batch out, which is
    // exactly the allocation the 2 MB already on the primary used to leave.
    CHECK_EQ(p2.shards[primary].size(), size_t(10));
    CHECK_EQ(p2.shards[secondary].size(), size_t(10));
    CHECK_EQ(plain.state(primary).pace_steered, uint64_t(0));
}

void test_pacing_leaves_single_link_and_controls_alone()
{
    named_case c("pacing_leaves_single_link_and_controls_alone");
    config cfg;
    cfg.pacing_enabled = true; // the controls must be untouched even with pacing on
    cfg.initial_capacity_bps = 100'000'000;
    cfg.pacing_max_debt_us = 200'000;
    auto shards = make_shards(20, 55);

    // One usable path: there is nowhere to steer to, so no debt may be charged
    // and the path must still carry the whole stream.
    scheduler single(cfg);
    single.note_submitted(primary, 5'000'000, t0);
    CHECK_EQ(single.state(primary).pace_debt_bytes, uint64_t(0));
    CHECK_EQ(single.pacing_penalty_us(primary), uint64_t(0));
    auto ps = single.schedule(shards, t0);
    CHECK_EQ(ps.shards[primary].size(), size_t(20));
    CHECK_EQ(single.state(primary).pace_steered, uint64_t(0));

    // The experimental controls keep their documented allocation even with both
    // paths up and one of them far behind its estimate.
    for (mode m: {mode::off, mode::fixed_split, mode::full_redundancy})
    {
        auto c2 = cfg;
        c2.mode = m;
        c2.duplicate_control_shards = false;
        scheduler sched(c2);
        sched.note_path_up(secondary, c2.initial_capacity_bps);
        sched.note_submitted(primary, 5'000'000, t0);
        CHECK_EQ(sched.pacing_penalty_us(primary), uint64_t(0));
        auto p = sched.schedule(shards, t0);
        CHECK_EQ(sched.state(primary).pace_steered, uint64_t(0));
        if (m == mode::off)
            CHECK_EQ(p.shards[primary].size(), size_t(20));
        else if (m == mode::fixed_split)
            CHECK_EQ(p.shards[primary].size() + p.shards[secondary].size(), size_t(20));
        else
            CHECK_EQ(p.duplicated_bytes, uint64_t(20 * 1400));
    }
}


// Measured egress-queue feedback: the host reads its own interface counters, so
// the kernel and device queue that receiver feedback cannot report is priced
// from measurements rather than guesses.
void test_reported_egress_queue_is_priced()
{
    named_case c("reported_egress_queue_is_priced");
    config cfg;
    cfg.pacing_enabled = true;
    cfg.initial_capacity_bps = 100'000'000;
    cfg.pacing_gain_pct = 100;
    cfg.pacing_max_debt_us = 200'000; // cap = 100 Mbps x 200 ms / 8 = 2.5 MB
    scheduler sched(cfg);
    sched.note_path_up(secondary, cfg.initial_capacity_bps);
    const uint64_t base = sched.projected_arrival_us(secondary, 0);

    // 300 kB queued on the way out is 24 ms of wire time at 100 Mbps.
    sched.note_path_queue_state(secondary, 300'000, 0, t0);
    CHECK_EQ(sched.state(secondary).queue_bytes, uint64_t(300'000));
    CHECK_EQ(sched.projected_arrival_us(secondary, 0), base + 24'000);

    // A surprising reading is clamped, so its influence stays bounded.
    sched.note_path_queue_state(secondary, 10'000'000, 0, t0);
    const uint64_t cap_bytes = cfg.initial_capacity_bps * cfg.pacing_max_debt_us / 8'000'000ull;
    CHECK_EQ(sched.state(secondary).queue_bytes, cap_bytes);
    CHECK_EQ(sched.projected_arrival_us(secondary, 0), base + cfg.pacing_max_debt_us);
}

void test_egress_drops_tighten_the_allowance()
{
    named_case c("egress_drops_tighten_the_allowance");
    config cfg;
    cfg.pacing_enabled = true;
    cfg.initial_capacity_bps = 100'000'000;
    cfg.pacing_gain_pct = 100;
    cfg.pacing_min_gain_pct = 25;
    cfg.queue_drop_factor = 0.5;
    cfg.pacing_max_debt_us = 200'000;
    scheduler sched(cfg);
    sched.note_path_up(secondary, cfg.initial_capacity_bps);
    CHECK_EQ(sched.state(secondary).pace_allow_pct, uint64_t(100));

    // Ten dropped datagrams: an immediate charge, and half the feed allowance.
    sched.note_path_queue_state(secondary, 0, 10, t0);
    CHECK_EQ(sched.state(secondary).pace_allow_pct, uint64_t(50));
    CHECK_EQ(sched.state(secondary).pace_drop_events, uint64_t(1));
    CHECK_EQ(sched.state(secondary).pace_debt_bytes, uint64_t(10 * 1400));

    sched.note_submitted(secondary, 1'000'000, t0);
    CHECK_EQ(sched.state(secondary).pace_debt_bytes, uint64_t(1'000'000 + 10 * 1400));

    // The tightened allowance drains the debt at 50 Mbps, not 100.
    sched.note_submitted(secondary, 0, at_us(20'000));
    CHECK_EQ(sched.state(secondary).pace_debt_bytes, uint64_t(1'014'000 - 125'000));

    // Same history with no drop seen: the full drain rate pays it off faster.
    scheduler clean(cfg);
    clean.note_path_up(secondary, cfg.initial_capacity_bps);
    clean.note_submitted(secondary, 1'000'000, t0);
    clean.note_submitted(secondary, 0, at_us(20'000));
    CHECK_EQ(clean.state(secondary).pace_debt_bytes, uint64_t(1'000'000 - 250'000));
}

void test_clean_samples_restore_the_allowance()
{
    named_case c("clean_samples_restore_the_allowance");
    config cfg;
    cfg.pacing_enabled = true;
    cfg.initial_capacity_bps = 100'000'000;
    cfg.pacing_gain_pct = 100;
    cfg.pacing_min_gain_pct = 25;
    cfg.queue_drop_factor = 0.5;
    cfg.queue_rise_pct = 2;
    scheduler sched(cfg);
    sched.note_path_up(secondary, cfg.initial_capacity_bps);

    sched.note_path_queue_state(secondary, 0, 7, t0);
    CHECK_EQ(sched.state(secondary).pace_allow_pct, uint64_t(50));

    // Samples with no new drops climb gradually and never past the configured
    // gain: fast fall, slow rise, as everywhere else in the scheduler.
    uint64_t previous = 50;
    for (int i = 1; i <= 40; ++i)
    {
        sched.note_path_queue_state(secondary, 0, 7, at_us(int64_t(i) * 1000));
        const uint64_t allow = sched.state(secondary).pace_allow_pct;
        CHECK(allow > previous || allow == cfg.pacing_gain_pct);
        CHECK(allow <= cfg.pacing_gain_pct);
        CHECK_EQ(sched.state(secondary).pace_drop_events, uint64_t(1));
        previous = allow;
        if (i == 1)
            CHECK_EQ(allow, uint64_t(52));
    }
    CHECK_EQ(sched.state(secondary).pace_allow_pct, uint64_t(100));

    // A counter that goes backwards (interface reset) is neither a drop event
    // nor a recovery sample.
    sched.note_path_queue_state(secondary, 0, 3, at_us(60'000));
    CHECK_EQ(sched.state(secondary).pace_allow_pct, uint64_t(100));
    CHECK_EQ(sched.state(secondary).pace_drop_events, uint64_t(1));
    CHECK_EQ(sched.state(secondary).queue_drops_observed, uint64_t(3));
}

void test_queue_feedback_leaves_single_link_and_controls_alone()
{
    named_case c("queue_feedback_leaves_single_link_and_controls_alone");
    config cfg;
    cfg.initial_capacity_bps = 100'000'000;

    // Queue feedback switched off: nothing is stored and nothing is charged.
    config off = cfg;
    off.queue_feedback_enabled = false;
    scheduler disabled(off);
    disabled.note_path_up(secondary, off.initial_capacity_bps);
    const uint64_t before = disabled.projected_arrival_us(secondary, 0);
    disabled.note_path_queue_state(secondary, 900'000, 5, t0);
    CHECK_EQ(disabled.state(secondary).queue_bytes, uint64_t(0));
    CHECK_EQ(disabled.state(secondary).pace_allow_pct, off.pacing_gain_pct);
    CHECK_EQ(disabled.projected_arrival_us(secondary, 0), before);

    // One usable path, and each experimental control: the measured queue is not
    // in play, so their projections are what they were.
    scheduler single(cfg);
    single.note_path_queue_state(primary, 900'000, 5, t0);
    CHECK_EQ(single.state(primary).queue_bytes, uint64_t(0));
    CHECK_EQ(single.state(primary).pace_drop_events, uint64_t(0));

    for (mode m: {mode::off, mode::fixed_split, mode::full_redundancy})
    {
        auto c2 = cfg;
        c2.mode = m;
        scheduler sched(c2);
        sched.note_path_up(secondary, c2.initial_capacity_bps);
        const uint64_t base = sched.projected_arrival_us(primary, 0);
        sched.note_path_queue_state(primary, 900'000, 5, t0);
        CHECK_EQ(sched.state(primary).queue_bytes, uint64_t(0));
        CHECK_EQ(sched.state(primary).pace_allow_pct, c2.pacing_gain_pct);
        CHECK_EQ(sched.projected_arrival_us(primary, 0), base);
    }
}

} // namespace

int main()
{
    test_mode_off_is_single_link();
    test_single_path_carries_everything();
    test_arrival_model_units();
    test_aggregation_splits_across_paths();
    test_stall_diverts_immediately();
    test_recovery_is_gradual();
    test_stalled_path_detected_from_feedback();
    test_lost_shards_stop_counting_as_queue();
    test_starved_path_climbs_back_once_retired();
    test_frame_accounting_is_bounded();
    test_abandoned_path_recovers_without_traffic();
    test_blind_recovery_is_capped();
    test_delivery_sample_ends_blind_recovery();
    test_pacing_charges_bursts_and_pays_off();
    test_pacing_gain_sets_the_drain_rate();
    test_pacing_prices_a_queue_the_receiver_cannot_see();
    test_pacing_leaves_single_link_and_controls_alone();
    test_reported_egress_queue_is_priced();
    test_egress_drops_tighten_the_allowance();
    test_clean_samples_restore_the_allowance();
    test_queue_feedback_leaves_single_link_and_controls_alone();
    test_capacity_falls_fast_and_rises_slowly();
    test_excessive_jitter_marks_path_degraded();
    test_duplicate_feedback_is_ignored();
    test_deadline_aware_duplication();
    test_congestion_guard_stops_duplication();
    test_full_redundancy_control();
    test_fixed_split_control();
    test_uplink_steering_switches_with_hysteresis();
    test_retransmit_budget();
    test_shard_cache_bounds();
    test_receiver_tracker_accounting();
    test_config_environment();
    test_path_up_down_transitions();
    test_endpoint_parsing_and_links();
    test_secondary_endpoint_selection();
    test_endpoint_enumeration();
    test_address_canonicalization();
    test_sample_window_percentiles();
    test_receiver_measures_assembly_spread();
    test_measured_submission_delay_is_separate_from_the_penalty();
    test_feedback_deadline_verdict_is_counted();
    test_state_line_reports_measured_distributions();
    test_receiver_uplink_selection();

    if (failures)
    {
        std::cout << failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "all multipath tests passed\n";
    return 0;
}
