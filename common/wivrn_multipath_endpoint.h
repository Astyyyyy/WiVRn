// Secondary-path endpoint discovery and validation for the WiVRn multipath
// transport.
//
// The headset offers interfaces it can reach the server through; the server
// answers with one of *its own* addresses that is on the same link as the
// offered address. Nothing is guessed from routing tables or metric values:
// both sides only use addresses they actually hold, and the server rejects an
// offer that lies on the link the session is already using.

#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <optional>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <vector>

namespace wivrn::multipath
{

struct endpoint
{
    std::string interface_name;
    // Textual form; IPv4 addresses are carried as IPv4 text and encoded as
    // IPv4-mapped IPv6 when placed in a socket address.
    std::string address;
    uint8_t prefix_length = 0;
    bool ipv4 = true;

    bool operator==(const endpoint &) const = default;
};

// Wired/USB-gadget naming is preferred: the point of this feature is USB next
// to Wi-Fi, and a VPN or bridge interface must not become a path by accident.
inline const std::vector<std::string> & preferred_interface_prefixes()
{
    static const std::vector<std::string> prefixes = {"usb", "rndis", "ncm", "ecm", "g_ether", "ath", "wlan", "enp", "eno", "eth"};
    return prefixes;
}

inline const std::vector<std::string> & denied_interface_prefixes()
{
    static const std::vector<std::string> prefixes = {"lo", "lo.", "tailscale", "docker", "br-", "virbr", "veth", "wg", "zt", "wlanap"};
    return prefixes;
}

inline int interface_priority(std::string_view name)
{
    const auto & prefixes = preferred_interface_prefixes();
    for (size_t i = 0; i < prefixes.size(); ++i)
        if (name.starts_with(prefixes[i]))
            return int(i);
    return int(prefixes.size());
}

inline bool interface_denied(std::string_view name)
{
    for (const auto & prefix: denied_interface_prefixes())
        if (name.starts_with(prefix))
            return true;
    return false;
}

inline std::optional<sockaddr_in6> parse_address(const std::string & text)
{
    sockaddr_in6 out{};
    out.sin6_family = AF_INET6;

    in_addr v4{};
    if (inet_pton(AF_INET, text.c_str(), &v4) == 1)
    {
        // IPv4-mapped: the WiVRn sockets are AF_INET6 dual-stack.
        out.sin6_addr = in6addr_any;
        out.sin6_addr.s6_addr[10] = 0xff;
        out.sin6_addr.s6_addr[11] = 0xff;
        memcpy(out.sin6_addr.s6_addr + 12, &v4, 4);
        return out;
    }

    in6_addr v6{};
    if (inet_pton(AF_INET6, text.c_str(), &v6) == 1)
    {
        // A link-local address is meaningless without its interface scope, and
        // the wire format does not carry one.
        if (IN6_IS_ADDR_LINKLOCAL(&v6))
            return {};
        out.sin6_addr = v6;
        return out;
    }

    return {};
}

inline std::string address_to_text(const sockaddr_in6 & address)
{
    if (IN6_IS_ADDR_V4MAPPED(&address.sin6_addr))
    {
        char buffer[INET_ADDRSTRLEN]{};
        in_addr v4{};
        memcpy(&v4, address.sin6_addr.s6_addr + 12, 4);
        inet_ntop(AF_INET, &v4, buffer, sizeof(buffer));
        return buffer;
    }
    char buffer[INET6_ADDRSTRLEN]{};
    inet_ntop(AF_INET6, &address.sin6_addr, buffer, sizeof(buffer));
    return buffer;
}

// The same address in the one spelling everything compares against. A socket's
// own IPv4 address comes back from getnameinfo as `::ffff:a.b.c.d` because the
// WiVRn sockets are AF_INET6 dual-stack, while endpoint enumeration lists that
// same address as `a.b.c.d`; the two spellings parse to the same bytes, so
// anything matching addresses to interfaces has to canonicalise first. Text that
// does not parse (a scoped link-local address, say) is returned unchanged.
inline std::string canonical_address_text(const std::string & text)
{
    const auto parsed = parse_address(text);
    if (!parsed)
        return text;
    return address_to_text(*parsed);
}

// Compare the first prefix_length bits. IPv4-mapped addresses compare as IPv4
// with a maximum of 32 bits, so a /64 never accidentally matches a v4 pair.
inline bool same_link(const std::string & a, const std::string & b, uint8_t prefix_length)
{
    auto pa = parse_address(a);
    auto pb = parse_address(b);
    if (not pa or not pb or prefix_length == 0)
        return false;

    const bool a_v4 = IN6_IS_ADDR_V4MAPPED(&pa->sin6_addr);
    const bool b_v4 = IN6_IS_ADDR_V4MAPPED(&pb->sin6_addr);
    if (a_v4 != b_v4)
        return false;
    if (a_v4 && prefix_length > 32)
        return false;
    if (not a_v4 && prefix_length > 128)
        return false;
    if (prefix_length == 0)
        return false;

    const uint8_t * ba = pa->sin6_addr.s6_addr + (a_v4 ? 12 : 0);
    const uint8_t * bb = pb->sin6_addr.s6_addr + (b_v4 ? 12 : 0);
    const uint8_t limit = a_v4 ? 32 : 128;

    for (uint8_t bit = 0; bit < prefix_length; ++bit)
    {
        const uint8_t mask = uint8_t(0x80 >> (bit % 8));
        if ((ba[bit / 8] & mask) != (bb[bit / 8] & mask))
            return false;
        if (bit >= limit)
            return false;
    }
    return true;
}

// Interfaces that are up, running and not obviously virtual, with a usable
// unicast address. Link-local IPv6 is skipped: it needs a scope identifier the
// wire format does not carry.
inline std::vector<endpoint> enumerate_endpoints()
{
    std::vector<endpoint> out;

    ifaddrs * interfaces = nullptr;
    if (getifaddrs(&interfaces) != 0)
        return out;

    for (const ifaddrs * ifa = interfaces; ifa != nullptr; ifa = ifa->ifa_next)
    {
        if (!ifa->ifa_addr || !ifa->ifa_name)
            continue;
        if (!(ifa->ifa_flags & IFF_UP) || !(ifa->ifa_flags & IFF_RUNNING) || (ifa->ifa_flags & IFF_LOOPBACK))
            continue;
        const std::string_view name = ifa->ifa_name;
        if (interface_denied(name))
            continue;

        endpoint e;
        e.interface_name = name;

        if (ifa->ifa_addr->sa_family == AF_INET)
        {
            const auto * sin = reinterpret_cast<sockaddr_in *>(ifa->ifa_addr);
            char buffer[INET_ADDRSTRLEN]{};
            inet_ntop(AF_INET, &sin->sin_addr, buffer, sizeof(buffer));
            e.address = buffer;
            e.ipv4 = true;
            e.prefix_length = 24; // replaced by the netmask below

            if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET)
            {
                const uint32_t network_order = reinterpret_cast<sockaddr_in *>(ifa->ifa_netmask)->sin_addr.s_addr;
                const uint32_t host_order = ntohl(network_order);
                uint8_t bits = 0;
                for (uint32_t m = host_order; m & 0x80000000u; m <<= 1)
                    ++bits;
                if (bits)
                    e.prefix_length = bits;
            }
        }
        else if (ifa->ifa_addr->sa_family == AF_INET6)
        {
            const auto * sin = reinterpret_cast<sockaddr_in6 *>(ifa->ifa_addr);
            if (IN6_IS_ADDR_LINKLOCAL(&sin->sin6_addr) || IN6_IS_ADDR_LOOPBACK(&sin->sin6_addr))
                continue;
            char buffer[INET6_ADDRSTRLEN]{};
            inet_ntop(AF_INET6, &sin->sin6_addr, buffer, sizeof(buffer));
            e.address = buffer;
            e.ipv4 = false;
            e.prefix_length = 64;

            if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET6)
            {
                const uint8_t * mask = reinterpret_cast<sockaddr_in6 *>(ifa->ifa_netmask)->sin6_addr.s6_addr;
                uint8_t bits = 0;
                for (uint8_t bit = 0; bit < 128; ++bit)
                {
                    if (!(mask[bit / 8] & (0x80 >> (bit % 8))))
                        break;
                    ++bits;
                }
                if (bits)
                    e.prefix_length = bits;
            }
        }
        else
        {
            continue;
        }

        if (e.address.empty())
            continue;
        out.push_back(std::move(e));
    }

    freeifaddrs(interfaces);

    std::stable_sort(out.begin(), out.end(), [](const endpoint & a, const endpoint & b) {
        const auto pa = interface_priority(a.interface_name);
        const auto pb = interface_priority(b.interface_name);
        if (pa != pb)
            return pa < pb;
        if (a.interface_name != b.interface_name)
            return a.interface_name < b.interface_name;
        return a.address < b.address;
    });

    return out;
}

// Server side: pick one of our own addresses that lives on the offered link,
// and refuse offers that are just the link the session already uses.
inline std::optional<endpoint> select_secondary_server_endpoint(const std::vector<endpoint> & server_endpoints,
                                                                const endpoint & offered,
                                                                const std::optional<std::string> & primary_local_address)
{
    if (offered.address.empty() || offered.prefix_length == 0)
        return {};

    // Already on this link: the "secondary" would be the same path.
    if (primary_local_address && same_link(*primary_local_address, offered.address, offered.prefix_length))
        return {};

    for (const auto & candidate: server_endpoints)
    {
        if (candidate.address == offered.address)
            continue;
        if (candidate.interface_name != offered.interface_name && !same_link(candidate.address, offered.address, offered.prefix_length))
            continue;
        if (!same_link(candidate.address, offered.address, offered.prefix_length))
            continue;
        return candidate;
    }
    return {};
}

} // namespace wivrn::multipath
