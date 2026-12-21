// WiVRn R2: count only datagrams accepted by the kernel.
#pragma once
#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>
#include <sys/socket.h>

namespace wivrn
{
struct udp_batch_result
{
    size_t submitted = 0;
    size_t bytes = 0;
    size_t calls = 0;
    size_t partials = 0;
    int error = 0;
    // Per-datagram wire bytes (IV included) for the accepted prefix, in submit
    // order. Multipath needs per-shard accounting; single-link callers ignore it.
    std::vector<uint32_t> message_bytes;
};

// The messages (including any encrypted payloads and IVs) must remain alive
// until this function returns. Retry only the unsent suffix; never re-encrypt.
template <typename Send>
udp_batch_result submit_udp_batch(std::span<mmsghdr> messages, Send send)
{
    udp_batch_result result;
    while (result.submitted < messages.size())
    {
        const auto count = std::min<size_t>(1024, messages.size() - result.submitted);
        auto * first = messages.data() + result.submitted;
        ++result.calls;
        const int n = send(first, static_cast<unsigned>(count));
        if (n < 0)
        {
            const int err = errno;
            if (err == EINTR)
                continue;
            result.error = err ? err : EIO;
            break;
        }
        if (n == 0 or static_cast<size_t>(n) > count)
        {
            result.error = EIO;
            break;
        }
        if (static_cast<size_t>(n) < count)
            ++result.partials;
        for (int i = 0; i < n; ++i)
        {
            result.bytes += first[i].msg_len;
            result.message_bytes.push_back(first[i].msg_len);
        }
        result.submitted += n;
    }
    return result;
}
} // namespace wivrn
