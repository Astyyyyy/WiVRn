#pragma once
#include <cstdint>
#include <cstring>
#include <span>
#include <optional>

namespace wivrn {
// Validate the entire low-overhead OBU stream before modifying any bytes.
inline std::optional<std::span<uint8_t>> strip_av1_padding(std::span<uint8_t> data)
{
    auto next = [&](size_t &pos, unsigned &type) {
        if (pos >= data.size()) return false;
        const auto h = data[pos++];
        if ((h & 0x81) || !(h & 2)) return false;
        type = (h >> 3) & 15;
        if (h & 4) {
            if (pos == data.size()) return false;
            ++pos;
        }
        uint64_t length = 0;
        for (unsigned i = 0; i < 8; ++i) {
            if (pos == data.size()) return false;
            const auto b = data[pos++];
            length |= uint64_t(b & 127) << (7*i);
            if (!(b & 128)) {
                if (length > data.size()-pos) return false;
                pos += static_cast<size_t>(length);
                return true;
            }
        }
        return false;
    };
    size_t pos = 0;
    bool padding = false;
    while (pos < data.size()) {
        unsigned type;
        if (!next(pos, type)) return std::nullopt;
        padding |= type == 15;
    }
    if (!padding) return data;
    pos = 0;
    size_t written = 0;
    while (pos < data.size()) {
        const size_t start = pos;
        unsigned type;
        if (!next(pos, type)) return std::nullopt;
        if (type == 15) continue;
        const size_t n = pos-start;
        if (written != start) std::memmove(data.data()+written, data.data()+start, n);
        written += n;
    }
    return data.first(written);
}
}
