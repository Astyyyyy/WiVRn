// Bounded store of recently submitted video shard payloads.
//
// Used by the multipath sender for two things that both need a payload to
// outlive the encoder's SendData call:
//   - pending flush: the kernel refused a datagram on every path, so the shard
//     is retried later instead of dropped (a hole in a frame costs the whole
//     frame at the decoder);
//   - deadline-aware selective retransmission of shards the receiver reported
//     missing.
//
// Memory bounds:
//   - accepted entries are evicted by both a byte budget and a frame-window
//     budget, so a stalled path cannot grow this store without limit;
//   - pending (not yet accepted anywhere) entries are never dropped silently,
//     because that would lose video data. They are released when the receiver
//     retires their frame or once the caller has flushed them, and
//     pending_bytes() is the signal for the caller to flush now.

#pragma once

#include "wivrn_multipath.h"

#include <cstdint>
#include <deque>
#include <span>
#include <vector>

namespace wivrn::multipath
{

struct shard_key
{
    uint8_t stream_idx = 0;
    uint64_t frame_idx = 0;
    uint16_t shard_idx = 0;

    bool operator==(const shard_key &) const = default;
};

class shard_cache
{
  public:
    struct entry
    {
        shard_key key;
        std::vector<uint8_t> payload;
        // True once the kernel has accepted this shard on at least one path.
        bool accepted = false;
    };

    explicit shard_cache(config cfg) :
            _cfg(cfg)
    {
    }

    // Store a copy of payload for key. Returns false when the byte budget is
    // already exhausted by pending entries, meaning the caller must flush
    // pending shards (blocking submit) before more data can be held.
    bool store(shard_key key, std::span<const uint8_t> payload, bool accepted)
    {
        // A new pending entry may not push the pending budget past its bound:
        // the caller must flush first. Existing keys are always updated.
        if (!accepted && !payload.empty() && !find(key)
            && pending_bytes() + payload.size_bytes() > _cfg.shard_cache_bytes)
            return false;

        for (auto & e: _entries)
            if (e.key == key)
            {
                _bytes -= e.payload.size();
                e.payload.assign(payload.begin(), payload.end());
                _bytes += e.payload.size();
                e.accepted = e.accepted or accepted;
                prune();
                return true;
            }

        entry e;
        e.key = key;
        e.payload.assign(payload.begin(), payload.end());
        e.accepted = accepted;
        _bytes += e.payload.size();
        _entries.push_back(std::move(e));
        prune();
        return true;
    }

    void mark_accepted(shard_key key)
    {
        for (auto & e: _entries)
            if (e.key == key)
            {
                e.accepted = true;
                return;
            }
    }

    entry * find(shard_key key)
    {
        for (auto & e: _entries)
            if (e.key == key)
                return &e;
        return nullptr;
    }

    std::vector<entry *> pending_mutable(size_t max_bytes = 0)
    {
        std::vector<entry *> out;
        size_t total = 0;
        for (auto & e: _entries)
        {
            if (e.accepted || e.payload.empty())
                continue;
            if (max_bytes && total + e.payload.size() > max_bytes && !out.empty())
                break;
            out.push_back(&e);
            total += e.payload.size();
        }
        return out;
    }

    std::vector<entry *> missing_mutable(const nack & n, size_t max_bytes = 0)
    {
        std::vector<entry *> out;
        size_t total = 0;
        for (size_t bit = 0; bit < n.described && bit < 64; ++bit)
        {
            if ((n.bitmap >> bit & 1u) == 0)
                continue;
            const shard_key key{n.stream_idx, n.frame_idx, uint16_t(n.first_missing + bit)};
            auto * e = find(key);
            if (!e || !e->accepted)
                continue;
            if (max_bytes && total + e->payload.size() > max_bytes && !out.empty())
                break;
            out.push_back(e);
            total += e->payload.size();
        }
        return out;
    }

    // Frames the sender has finished transmitting: their shards can no longer be
    // part of the receiver's current frame once they leave the window.
    uint64_t oldest_frame() const
    {
        if (_entries.empty())
            return 0;
        return _entries.front().key.frame_idx;
    }

    const entry * find(shard_key key) const
    {
        for (const auto & e: _entries)
            if (e.key == key)
                return &e;
        return nullptr;
    }

    // Oldest first, up to max_bytes of not-yet-accepted shards.
    std::vector<const entry *> pending(size_t max_bytes = 0) const
    {
        std::vector<const entry *> out;
        size_t total = 0;
        for (const auto & e: _entries)
        {
            if (e.accepted || e.payload.empty())
                continue;
            if (max_bytes && total + e.payload.size() > max_bytes && !out.empty())
                break;
            out.push_back(&e);
            total += e.payload.size();
        }
        return out;
    }

    // Shards described by a receiver NACK that are still held here.
    std::vector<const entry *> missing(const nack & n, size_t max_bytes = 0) const
    {
        std::vector<const entry *> out;
        size_t total = 0;
        for (size_t bit = 0; bit < n.described && bit < 64; ++bit)
        {
            if ((n.bitmap >> bit & 1u) == 0)
                continue;
            const shard_key key{n.stream_idx, n.frame_idx, uint16_t(n.first_missing + bit)};
            const auto * e = find(key);
            // Only retransmit what did arrive somewhere: not-yet-accepted
            // shards are handled by pending(), never twice.
            if (!e || !e->accepted)
                continue;
            if (max_bytes && total + e->payload.size() > max_bytes && !out.empty())
                break;
            out.push_back(e);
            total += e->payload.size();
        }
        return out;
    }

    // The receiver has moved past frame_idx, so frames at or before
    // frame_idx - shard_cache_frames can no longer contribute to a decoded
    // frame and are released, pending included.
    void note_frame_retired(uint64_t frame_idx)
    {
        while (!_entries.empty() && _entries.front().key.frame_idx + _cfg.shard_cache_frames <= frame_idx)
            drop_front();
    }

    size_t bytes() const
    {
        return _bytes;
    }

    size_t entries() const
    {
        return _entries.size();
    }

    bool has_pending() const
    {
        return pending_bytes() != 0;
    }

    size_t pending_bytes() const
    {
        size_t total = 0;
        for (const auto & e: _entries)
            if (!e.accepted)
                total += e.payload.size();
        return total;
    }

    config & mutable_cfg()
    {
        return _cfg;
    }

  private:
    void drop_front()
    {
        _bytes -= _entries.front().payload.size();
        _entries.pop_front();
    }

    // Evict accepted entries only; pending entries are released by the caller
    // flushing them or by note_frame_retired.
    void prune()
    {
        auto evictible = [this](size_t stop_at_index) {
            for (size_t i = 0; i < stop_at_index; ++i)
                if (_entries[i].accepted)
                    return i;
            return std::numeric_limits<size_t>::max();
        };

        if (!_entries.empty())
        {
            const uint64_t newest = _entries.back().key.frame_idx;
            while (_bytes > 0 && !_entries.empty() && _entries.front().key.frame_idx + _cfg.shard_cache_frames <= newest)
            {
                const size_t victim = evictible(_entries.size());
                if (victim == std::numeric_limits<size_t>::max())
                    break;
                // Only evict entries that have left the window.
                if (_entries[victim].key.frame_idx + _cfg.shard_cache_frames > newest)
                    break;
                _bytes -= _entries[victim].payload.size();
                _entries.erase(_entries.begin() + long(victim));
            }
        }

        while (_bytes > _cfg.shard_cache_bytes)
        {
            const size_t victim = evictible(_entries.size());
            if (victim == std::numeric_limits<size_t>::max())
                break;
            _bytes -= _entries[victim].payload.size();
            _entries.erase(_entries.begin() + long(victim));
        }
    }

    config _cfg;
    std::deque<entry> _entries;
    size_t _bytes = 0;
};

} // namespace wivrn::multipath
