/*
 * WiVRn VR streaming
 * Copyright (C) 2022  Guillaume Meunier <guillaume.meunier@centraliens.net>
 * Copyright (C) 2022  Patrick Nicolas <patricknicolas@laposte.net>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include "wivrn_connection.h"
#include "configuration.h"
#include "wivrn_multipath_endpoint.h"
#include "protocol_version.h"
#include "secrets.h"
#include "smp.h"
#include "wivrn_ipc.h"
#include "wivrn_packets.h"
#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <ctime>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <netdb.h>
#include <poll.h>
#include <regex>
#include <string_view>
#include <sys/socket.h>
#include <variant>

using namespace std::chrono_literals;
namespace
{
// Used by the session setup path as well as by negotiation, so it lives above
// both.
void multipath_log(std::string_view message)
{
	// Negotiation and scheduling decisions are only diagnosable if the log says
	// when they happened: the client's endpoint deadlines are in seconds.
	const auto now = std::chrono::system_clock::now();
	const std::time_t seconds = std::chrono::system_clock::to_time_t(now);
	const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count() % 1000;
	std::tm local{};
	localtime_r(&seconds, &local);
	char stamp[16];
	std::strftime(stamp, sizeof(stamp), "%H:%M:%S", &local);
	std::fprintf(stderr, "[multipath] %s.%03d %.*s\n", stamp, int(ms), unsigned(message.size()), message.data());
	fflush(stderr);
}
} // namespace

// Experimental cap for the connected UDP stream, not the TCP control socket.
// Linux fq enforces this rate without sleeping in the encoder thread.
static void configure_stream_pacing(int fd)
{
	const char * env = std::getenv("WIVRN_STREAM_PACING_MBPS");
	if (!env)
		return;
	std::string_view text(env);
	uint64_t mbps = 0;
	auto result = std::from_chars(text.data(), text.data() + text.size(), mbps);
	if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || mbps > 100000)
		throw std::runtime_error("Invalid WIVRN_STREAM_PACING_MBPS (expected integer 0..100000)");
	if (mbps == 0)
		return;

	uint64_t bytes_per_second = mbps * 125000;
	if (setsockopt(fd, SOL_SOCKET, SO_MAX_PACING_RATE, &bytes_per_second, sizeof(bytes_per_second)) < 0)
		throw std::system_error(errno, std::system_category(), "SO_MAX_PACING_RATE");
	uint64_t effective = 0;
	socklen_t len = sizeof(effective);
	if (getsockopt(fd, SOL_SOCKET, SO_MAX_PACING_RATE, &effective, &len) < 0)
		throw std::system_error(errno, std::system_category(), "getsockopt SO_MAX_PACING_RATE");
	if (len != sizeof(effective) || effective != bytes_per_second)
		throw std::runtime_error("Unexpected SO_MAX_PACING_RATE readback");
	std::fprintf(stderr, "[network-r1] UDP stream pacing cap: %llu Mbps (%llu bytes/s); requires fq on egress\n",
	             static_cast<unsigned long long>(mbps), static_cast<unsigned long long>(effective));
}

// Ignored until connection is established
static void handle_event_from_main_loop(to_monado::stop) {}
static void handle_event_from_main_loop(to_monado::disconnect) {}
static void handle_event_from_main_loop(to_monado::set_bitrate) {}
static void handle_event_from_main_loop(wivrn::to_headset::stream_tab_change) {}

static std::string clean_key(std::string key)
{
	static const std::regex header{"^-+BEGIN .*-+$", std::regex_constants::multiline};
	static const std::regex footer{"^-+END .*-+$", std::regex_constants::multiline};
	static const std::regex whitespace{"[[:space:]]"};

	key = std::regex_replace(key, header, "");
	key = std::regex_replace(key, footer, "");
	key = std::regex_replace(key, whitespace, "");

	return key;
}

wivrn::incorrect_pin::incorrect_pin() :
        std::runtime_error("Incorrect PIN") {}

wivrn::wivrn_connection::wivrn_connection(std::stop_token stop_token, encryption_state state, std::string pin, TCP && tcp) :
        control(std::move(tcp)),
        stream(-1),
        pin(pin),
        state(state)
{
	init(stop_token);
}

void wivrn::wivrn_connection::init(std::stop_token stop_token, std::function<void()> tick)
{
	active = false;
	multipath_configure();

	sockaddr_in6 server_address;
	socklen_t len = sizeof(server_address);
	if (getsockname(control.get_fd(), (sockaddr *)&server_address, &len) < 0)
	{
		throw std::system_error(errno, std::system_category(), "Cannot get socket port");
	}
	int port = ntohs(((struct sockaddr_in6 *)&server_address)->sin6_port);

	sockaddr_in6 client_address;
	len = sizeof(client_address);
	if (getpeername(control.get_fd(), (sockaddr *)&client_address, &len) < 0)
	{
		throw std::system_error(errno, std::system_category(), "Cannot get client address");
	}

	if (configuration().tcp_only)
	{
		port = -1;
	}
	else
	{
		stream = decltype(stream)();
		stream.bind(server_address);
	}

	auto receive = [&](std::optional<std::chrono::seconds> timeout = std::nullopt, bool allow_stream_socket = false) {
		// Returns the packet and the port (on the stream socket) or -1 (on the control socket)

		std::chrono::steady_clock::time_point timeout_abs{};
		if (timeout)
			timeout_abs = std::chrono::steady_clock::now() + *timeout;

		while (true)
		{
			if (stop_token.stop_requested())
				throw std::runtime_error("Connection cancelled");

			tick();

			pollfd fds[3] = {};
			if (allow_stream_socket)
			{
				fds[0].events = POLLIN;
				fds[0].fd = stream.get_fd();
			}
			fds[1].events = POLLIN;
			fds[1].fd = control.get_fd();
			fds[2].events = POLLIN;
			fds[2].fd = wivrn_ipc_socket_monado->get_fd();

			// Make sure tick() is called at least every 100ms
			int r = ::poll(fds, std::size(fds), 100);
			if (r < 0)
				throw std::system_error(errno, std::system_category());

			if (allow_stream_socket and (fds[0].revents & (POLLHUP | POLLERR)))
				throw std::runtime_error("Error on stream socket");

			if (fds[1].revents & (POLLHUP | POLLERR))
				throw std::runtime_error("Error on control socket");

			if (fds[2].revents & (POLLHUP | POLLERR))
				throw std::runtime_error("Error on IPC socket");

			if (allow_stream_socket and (fds[0].revents & POLLIN))
			{
				auto [raw_packet, peer_addr] = stream.receive_from_raw();

				// Ignore packets sent from the wrong address
				if (memcmp(&peer_addr.sin6_addr, &client_address.sin6_addr, sizeof(peer_addr.sin6_addr)) == 0)
					return std::make_pair(raw_packet.deserialize<from_headset::packets>(), (int)htons(peer_addr.sin6_port));
			}

			if (fds[1].revents & POLLIN)
			{
				std::optional<from_headset::packets> packet = control.receive();
				if (packet)
					return std::make_pair(std::move(*packet), -1);
			}

			if (fds[2].revents & POLLIN)
			{
				auto packet = receive_from_main();
				if (packet)
					std::visit([](auto && x) { handle_event_from_main_loop(x); }, *packet);
			}

			if (timeout and std::chrono::steady_clock::now() > timeout_abs)
			{
				throw std::runtime_error("No handshake received from client");
			}
		}
	};

	// Wait for client to send handshake packet
	auto crypto_handshake = std::get<from_headset::crypto_handshake>(receive(10s).first);

	if (crypto_handshake.protocol_version != wivrn::protocol_version)
	{
		control.send(to_headset::crypto_handshake{
		        .state = to_headset::crypto_handshake::crypto_state::incompatible_version,
		});
		throw std::runtime_error("Incompatible protocol version");
	}

	crypto::key headset_key = crypto::key::from_public_key(crypto_handshake.public_key);
	bool is_public_key_known = std::ranges::any_of(
	        wivrn::known_keys(),
	        [key = clean_key(crypto_handshake.public_key)](const wivrn::headset_key & k) {
		        return k.public_key == key;
	        });

	switch (state)
	{
		case encryption_state::disabled:
			// Encryption and authentication are disabled
			control.send(to_headset::crypto_handshake{
			        .state = to_headset::crypto_handshake::crypto_state::encryption_disabled,
			});
			break;

		case encryption_state::enabled:
			if (not is_public_key_known)
			{
				control.send(to_headset::crypto_handshake{
				        .state = to_headset::crypto_handshake::crypto_state::pairing_disabled,
				});
				throw std::runtime_error("Client not known and pairing is disabled");
			}

			[[fallthrough]];

		case encryption_state::pairing:
			// Generate an ephemeral key pair just for exchanging the AES key
			crypto::key server_key = crypto::key::generate_x448_keypair();

			control.send(to_headset::crypto_handshake{
			        .public_key = server_key.public_key(),
			        .state = is_public_key_known
			                         ? to_headset::crypto_handshake::crypto_state::client_already_paired
			                         : to_headset::crypto_handshake::crypto_state::pin_needed,
			});

			if (not is_public_key_known)
			{
				try
				{
					// Check the PIN
					crypto::smp pin_check;

					auto msg1 = std::get<from_headset::pin_check_1>(receive(2min).first).message;

					auto msg2 = pin_check.step2(msg1, pin);
					control.send(to_headset::pin_check_2{msg2});

					auto msg3 = std::get<from_headset::pin_check_3>(receive(10s).first).message;

					auto [msg4, pin_match] = pin_check.step4(msg3);
					control.send(to_headset::pin_check_4{msg4});

					if (not pin_match)
						throw incorrect_pin{};
				}
				catch (crypto::smp_cheated &)
				{
					throw std::runtime_error("Unable to check PIN");
				}
			}

			secrets s{server_key, headset_key, is_public_key_known ? "000000" : pin};
			control.set_aes_key_and_ivs(s.control_key, s.control_iv_from_headset, s.control_iv_to_headset);
			stream.set_aes_key_and_ivs(s.stream_key, s.stream_iv_header_from_headset, s.stream_iv_header_to_headset);
			_stream_keys = stream_key_material{
			        .key = s.stream_key,
			        .receive_iv_header = s.stream_iv_header_from_headset,
			        .send_iv_header = s.stream_iv_header_to_headset,
			};
			break;
	}

	// Wait for confirmation that the client has set up encryption
	if (not std::holds_alternative<from_headset::crypto_handshake>(receive().first))
		throw std::runtime_error("No handshake received from client");

	control.send(to_headset::handshake{.stream_port = port});

	auto handshake_result = receive(10s, true);
	auto stream_handshake = std::move(handshake_result.first);
	int client_port = handshake_result.second;

	// The offer precedes the stream handshake by design, so it can be the first
	// thing read here. Keep it for the negotiation below: failing the session
	// over an optional feature is the one outcome multipath must never cause.
	while (std::holds_alternative<from_headset::multipath_offer>(stream_handshake))
	{
		_multipath_early_offer = std::get<from_headset::multipath_offer>(stream_handshake);
		multipath_log("secondary offer received during the stream handshake");
		auto next = receive(10s, true);
		stream_handshake = std::move(next.first);
		client_port = next.second;
	}

	// Check the packet type
	if (not std::holds_alternative<from_headset::handshake>(stream_handshake))
	{
		throw std::runtime_error("No handshake received from client");
	}

	if (client_port >= 0)
	{
		client_address.sin6_port = htons(client_port);
		stream.connect(client_address);
		stream.set_send_buffer_size(1024 * 1024 * 5);
		configure_stream_pacing(stream.get_fd());
	}
	else
	{
		// No stream socket
		stream = decltype(stream)(-1);
	}

	// The offer precedes the stream handshake by design, so the secondary
	// endpoint answer is put on the wire before the handshake that starts the
	// session: the headset sees the offer, this answer and the handshake in one
	// batch, and can bring its secondary socket up immediately. A failure here
	// only ever leaves the session single-link.
	auto early_packet = multipath_negotiate(stop_token, tick, server_address);

	control.send(to_headset::handshake{.stream_port = port});

	if (early_packet and std::holds_alternative<from_headset::headset_info_packet>(*early_packet))
	{
		info_packet = std::get<from_headset::headset_info_packet>(std::move(*early_packet));
	}
	else
	{
		// An offer can arrive here when the client is slow to send it. Skipping
		// it keeps the session working with a multipath headset and a server
		// configured with WIVRN_MULTIPATH=off.
		while (true)
		{
			auto packet = receive(10s).first;
			if (std::holds_alternative<from_headset::multipath_offer>(packet))
			{
				multipath_log("ignoring a secondary offer received after the handshake");
				continue;
			}
			info_packet = std::get<from_headset::headset_info_packet>(std::move(packet));
			break;
		}
	}

	active = true;

	if (state == encryption_state::pairing and not is_public_key_known)
		wivrn::add_known_key({
		        .public_key = clean_key(headset_key.public_key()),
		        .name = crypto_handshake.name,
		});
	else if (state != encryption_state::disabled)
		wivrn::update_last_connection_timestamp(clean_key(headset_key.public_key()));
}

void wivrn::wivrn_connection::reset(std::stop_token stop, TCP && tcp, std::function<void()> tick)
{
	if (stream)
		stream = decltype(stream)();
	if (secondary)
		secondary = decltype(secondary)(-1);
	_multipath_active = false;
	_multipath_early_offer.reset();
	_multipath_secondary.reset();
	_stream_keys.reset();
	_uplink_path_index.store(-1);
	_templates.clear();
	_multipath_nack_count = 0;

	control = std::move(tcp);
	init(stop, tick);
}

void wivrn::wivrn_connection::shutdown()
{
	if (stream)
		::shutdown(stream.get_fd(), SHUT_RDWR);
	if (control)
		::shutdown(control.get_fd(), SHUT_RDWR);
}

std::optional<wivrn::from_headset::packets> wivrn::wivrn_connection::poll_control(int timeout)
{
	pollfd fds{};
	fds.events = POLLIN;
	fds.fd = control.get_fd();

	int r = ::poll(&fds, 1, timeout);
	if (r < 0)
		throw std::system_error(errno, std::system_category());

	if (r > 0 && (fds.revents & POLLIN))
	{
		return control.receive();
	}

	return {};
}

namespace
{
constexpr std::chrono::milliseconds multipath_offer_wait{1000};
// Long, because the headset cannot introduce itself before the session is live
// and this socket is only polled once the session loop is running: the answer
// can legitimately sit in the queue for as long as session setup takes. Giving
// up costs only bandwidth, so waiting longer than necessary is the safe error.
constexpr std::chrono::milliseconds multipath_secondary_wait{15000};

// A networking sysfs counter: one unsigned integer and nothing else.
bool read_u64_file(const std::string & path, uint64_t & out)
{
	FILE * file = fopen(path.c_str(), "re");
	if (!file)
		return false;
	char buffer[64]{};
	bool read = fgets(buffer, sizeof(buffer), file) != nullptr;
	fclose(file);
	if (!read)
		return false;
	uint64_t parsed = 0;
	auto [ptr, ec] = std::from_chars(buffer, buffer + std::strlen(buffer), parsed);
	(void)ptr;
	if (ec != std::errc{})
		return false;
	out = parsed;
	return true;
}

// Interface names are only ever used to build one shell command, so keep them
// to a plainly safe subset and drop anything else.
std::string safe_tx_iface(std::string_view name)
{
	if (name.empty() or name.size() > 64)
		return {};
	for (char ch: name)
	{
		const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
		                ch == '_' || ch == '-' || ch == '.';
		if (!ok)
			return {};
	}
	return std::string(name);
}

// Which of our own interfaces owns this numeric address. The endpoint
// enumeration used for negotiation already knows every usable address and its
// interface, so reuse it instead of a second route lookup.
std::string interface_for_address_text(const std::string & address)
{
	// The stream socket is AF_INET6 dual-stack, so its own IPv4 address arrives
	// here as `::ffff:a.b.c.d` while enumeration lists `a.b.c.d`. Without
	// canonicalising, the primary path's egress queue was never resolved and
	// pacing ran estimate-only on that path (measured: the probe reported only
	// the secondary, whose interface name comes from negotiation instead).
	const std::string canonical = wivrn::multipath::canonical_address_text(address);
	for (const auto & endpoint: wivrn::multipath::enumerate_endpoints())
		if (endpoint.address == canonical)
			return endpoint.interface_name;
	return {};
}

// Interface owning a socket's own local address, plus the address text for the
// log line when it cannot be resolved: a wildcard or an address the endpoint
// enumeration does not list leaves the probe off, and that is worth seeing.
std::pair<std::string, std::string> local_interface_for_fd(int fd)
{
	sockaddr_storage storage{};
	socklen_t length = sizeof(storage);
	if (getsockname(fd, reinterpret_cast<sockaddr *>(&storage), &length) != 0)
		return {};
	char host[NI_MAXHOST]{};
	if (getnameinfo(reinterpret_cast<const sockaddr *>(&storage), length, host, sizeof(host), nullptr, 0, NI_NUMERICHOST) != 0)
		return {};
	const std::string address = host;
	return {interface_for_address_text(address), address};
}

// The queue disc's own drop count and backlog, which is where egress datagrams
// go missing when it is the qdisc and not the driver queue overflowing. Reads
// only and unprivileged; the driver queue's own byte count comes from sysfs.
bool read_tx_qdisc_stats(const std::string & iface, uint64_t & dropped, uint64_t & backlog_bytes)
{
	FILE * pipe = popen(("tc -s qdisc show dev " + iface + " 2>/dev/null").c_str(), "re");
	if (!pipe)
		return false;
	std::string text;
	char buffer[4096];
	size_t got = 0;
	while ((got = fread(buffer, 1, sizeof(buffer), pipe)) > 0)
		text.append(buffer, got);
	pclose(pipe);

	const auto drop_at = text.find("dropped ");
	if (drop_at == std::string::npos)
		return false;
	dropped = std::strtoull(text.c_str() + drop_at + std::strlen("dropped "), nullptr, 10);
	const auto backlog_at = text.find("backlog ");
	backlog_bytes = backlog_at == std::string::npos ? 0 : std::strtoull(text.c_str() + backlog_at + std::strlen("backlog "), nullptr, 10);
	return true;
}

uint64_t shard_wire_bytes(const wivrn::to_headset::video_stream_data_shard & shard)
{
	// Variant index byte, the serialized shard, and the 8 byte IV the socket prepends.
	return wivrn::serialized_size(shard) + 1 + sizeof(uint64_t);
}
} // namespace

void wivrn::wivrn_connection::multipath_configure()
{
	_multipath_config = multipath::config::from_env();
	if (_multipath_config->mode == multipath::mode::off)
	{
		multipath_log("disabled by configuration");
		return;
	}
	_multipath_scheduler = std::make_unique<multipath::scheduler>(*_multipath_config);
	_multipath_cache = std::make_unique<multipath::shard_cache>(*_multipath_config);
	_multipath_scheduler->note_path_up(multipath::primary);
}

std::optional<wivrn::from_headset::packets> wivrn::wivrn_connection::multipath_negotiate(std::stop_token stop_token,
                                                                                  const std::function<void()> & tick,
                                                                                  const sockaddr_in6 & server_address)
{
	if (not _multipath_config or _multipath_config->mode == multipath::mode::off)
		return {};
	if (not stream)
		return {};

	try
	{
		multipath::endpoint offer{};
		if (_multipath_early_offer)
		{
			offer.interface_name = _multipath_early_offer->interface_name;
			offer.address = _multipath_early_offer->local_address;
			offer.prefix_length = _multipath_early_offer->prefix_length;
			offer.ipv4 = offer.address.find(':') == std::string::npos;
			_multipath_early_offer.reset();
		}
		const auto offer_deadline = std::chrono::steady_clock::now() + multipath_offer_wait;
		while (offer.address.empty() && std::chrono::steady_clock::now() < offer_deadline)
		{
			if (stop_token.stop_requested())
				return {};
			tick();

			pollfd pfd{control.get_fd(), POLLIN, 0};
			int r = ::poll(&pfd, 1, 100);
			if (r < 0)
			{
				if (errno == EINTR)
					continue;
				return {};
			}
			if (not (pfd.revents & POLLIN))
				continue;

			// poll says the kernel has bytes; TCP::receive_pending only reports
			// frames that have already been read, so read one here.
			auto packets = control.receive();
			if (not packets)
				continue;
			if (auto * offered = std::get_if<from_headset::multipath_offer>(&*packets))
			{
				offer.interface_name = offered->interface_name;
				offer.address = offered->local_address;
				offer.prefix_length = offered->prefix_length;
				offer.ipv4 = offer.address.find(':') == std::string::npos;
				break;
			}
			// A headset that does not speak multipath goes straight to its
			// information packet. Hand it back to the caller: losing it would
			// fail the session, which must never happen because of this
			// optional feature.
			multipath_log("no secondary offer before this control packet; staying single-link");
			return packets;
		}

		if (offer.address.empty())
		{
			multipath_log("no secondary endpoint offered; single link retained");
			return {};
		}

		const std::string primary_local = multipath::address_to_text(server_address);
		const auto server_endpoints = multipath::enumerate_endpoints();
		const auto selected = multipath::select_secondary_server_endpoint(server_endpoints, offer, primary_local);
		if (not selected)
		{
			control.send(to_headset::multipath_reject{.reason = "no server address on the offered link"});
			multipath_log("offer " + offer.interface_name + " " + offer.address + " has no matching server address");
			return {};
		}

		secondary = decltype(secondary)();
		// The Frame reaches the host over IPv4 on usb0 while these are AF_INET6
		// sockets, so the dual stack has to be asked for and not assumed:
		// /proc/sys/net/ipv6/bindv6only decides the default otherwise.
		secondary.set_v6only(false);
		// Bound to the address offered, not to a wildcard: a datagram accepted
		// here then proves the traffic really arrived on the offered link.
		bool pinned = false;
		if (auto server_endpoint = multipath::parse_address(selected->address))
		{
			auto bind_address = *server_endpoint;
			bind_address.sin6_port = 0;
			try
			{
				secondary.bind(bind_address);
				pinned = true;
			}
			catch (const std::exception & e)
			{
				// An address the kernel will not take must not lose the path.
				multipath_log(std::string("secondary cannot bind ") + selected->address + ": " + e.what() + "; using a wildcard");
				secondary = decltype(secondary)();
				secondary.set_v6only(false);
			}
		}
		if (not pinned)
		{
			sockaddr_in6 wildcard{};
			wildcard.sin6_family = AF_INET6;
			wildcard.sin6_addr = in6addr_any;
			secondary.bind(wildcard);
		}
		secondary.set_nonblocking(true);
		secondary.set_send_buffer_size(1024 * 1024 * 5);
		if (_stream_keys)
			secondary.set_aes_key_and_ivs(_stream_keys->key,
			                              _stream_keys->receive_iv_header,
			                              _stream_keys->send_iv_header);

		const uint16_t port = secondary.local_port();
		control.send(to_headset::multipath_accept{
		        .server_address = selected->address,
		        .port = port,
		        .mode = static_cast<uint8_t>(_multipath_config->mode),
		});
		multipath_log("accept sent on " + offer.interface_name + " server=" + selected->address + " port=" + std::to_string(port)
		              + std::string(" bind=") + (pinned ? "offered" : "wildcard"));

		const auto peer = multipath::parse_address(offer.address);
		if (not peer)
		{
			secondary = decltype(secondary)(-1);
			control.send(to_headset::multipath_reject{.reason = "unparsable offer address"});
			return {};
		}

		// The headset must introduce itself on the secondary socket, from the
		// address it offered; the port is whatever it bound, so it comes from
		// the datagram itself. It cannot do that before the session is live,
		// because its own stream handshake is still outstanding, so record what
		// is pending and finish the confirmation in the session poll loop.
		multipath_secondary_pending pending;
		pending.peer = *peer;
		pending.iface = selected->interface_name;
		pending.describe = selected->interface_name + " " + selected->address + ":" + std::to_string(port) + " <-> headset "
		                   + offer.interface_name + " " + offer.address;
		pending.deadline = std::chrono::steady_clock::now() + multipath_secondary_wait;
		_multipath_secondary = std::move(pending);
	}
	catch (const std::exception & e)
	{
		if (secondary)
			secondary = decltype(secondary)(-1);
		_multipath_active = false;
		multipath_log(std::string("negotiation failed: ") + e.what() + "; single link retained");
	}
	return {};
}

// Read the host's own egress counters for each path and hand them to the
// scheduler: the bytes the kernel has queued on the way out, and the datagrams
// it has dropped. Receiver feedback cannot see either, and a UDP send that the
// device dropped is still reported as sent.
void wivrn::wivrn_connection::multipath_sample_tx_queues(std::chrono::steady_clock::time_point now)
{
	if (not _multipath_scheduler or not _multipath_config)
		return;
	if (not _multipath_config->pacing_enabled or not _multipath_config->queue_feedback_enabled)
		return;

	// Only filled while the interfaces are first resolved; the report below is
	// printed once, and a primary that could not be resolved is worth naming.
	std::string primary_unresolved;
	if (not _multipath_tx_resolved)
	{
		_multipath_tx_resolved = true;
		// WIVRN_MULTIPATH_TX_IFACES overrides detection: primary,secondary.
		std::string_view names = _multipath_config->tx_ifaces;
		for (size_t i = 0; i < _multipath_tx_ifaces.size() and not names.empty(); ++i)
		{
			const auto comma = names.find(',');
			const std::string_view part = names.substr(0, comma);
			if (not part.empty())
				_multipath_tx_ifaces[i] = safe_tx_iface(part);
			if (comma == std::string_view::npos)
				break;
			names = names.substr(comma + 1);
		}
		if (_multipath_tx_ifaces[multipath::primary].empty() && stream)
		{
			auto [detected, address] = local_interface_for_fd(stream.get_fd());
			if (!detected.empty())
				_multipath_tx_ifaces[multipath::primary] = safe_tx_iface(detected);
			else
				primary_unresolved = address;
		}
		for (auto & name: _multipath_tx_ifaces)
			if (not name.empty())
				name = safe_tx_iface(name);
	}

	if (not _multipath_tx_reported)
	{
		_multipath_tx_reported = true;
		std::string seen;
		for (size_t i = 0; i < _multipath_tx_ifaces.size(); ++i)
			if (not _multipath_tx_ifaces[i].empty())
				seen += (seen.empty() ? "" : ",") + std::string(i == multipath::primary ? "primary=" : "secondary=") + _multipath_tx_ifaces[i];
		if (seen.empty())
			multipath_log("tx queue probe unavailable; pacing stays estimate-only");
		else
			multipath_log("tx queue probe on: " + seen
			              + (primary_unresolved.empty() ? "" : " (primary unresolved, local " + primary_unresolved + ")"));
	}

	// Cheap sysfs counters at the feedback cadence; the qdisc query is a process
	// invocation, so it runs only once per state line.
	const auto sysfs_every = std::max(std::chrono::microseconds(1000), std::chrono::microseconds(_multipath_config->feedback_interval_us));
	if (now < _multipath_tx_sysfs_next)
		return;
	_multipath_tx_sysfs_next = now + sysfs_every;

	const bool qdisc_due = now >= _multipath_tx_qdisc_next;
	if (qdisc_due)
		_multipath_tx_qdisc_next = now + std::max<std::chrono::milliseconds>(100ms, std::chrono::milliseconds(_multipath_config->log_interval_ms));

	for (size_t i = 0; i < _multipath_tx_ifaces.size(); ++i)
	{
		const auto & iface = _multipath_tx_ifaces[i];
		if (iface.empty())
			continue;

		uint64_t inflight = 0;
		read_u64_file("/sys/class/net/" + iface + "/queues/tx-0/byte_queue_limits/inflight", inflight);
		if (uint64_t value = 0; read_u64_file("/sys/class/net/" + iface + "/statistics/tx_dropped", value))
			_multipath_tx_drops[i] = value;

		if (qdisc_due and not _multipath_tx_qdisc_off[i])
		{
			uint64_t dropped = 0;
			uint64_t backlog = 0;
			if (read_tx_qdisc_stats(iface, dropped, backlog))
			{
				_multipath_tx_qdisc_drops[i] = dropped;
				_multipath_tx_backlog[i] = backlog;
			}
			else
				_multipath_tx_qdisc_off[i] = true;
		}

		const uint64_t queued = std::max(inflight, _multipath_tx_backlog[i]);
		_multipath_scheduler->note_path_queue_state(multipath::path_index(i),
		                                            queued,
		                                            _multipath_tx_drops[i] + _multipath_tx_qdisc_drops[i],
		                                            now);
	}
}

void wivrn::wivrn_connection::multipath_log_state(std::chrono::steady_clock::time_point now)
{
	multipath_sample_tx_queues(now);

	// Callers hold _video_send_mutex. Feedback is not required for this to run:
	// a path that has stopped reporting is exactly the case worth seeing.
	if (not _multipath_scheduler or not _multipath_config or _multipath_config->log_interval_ms == 0)
		return;
	if (now < _multipath_log_next)
		return;
	_multipath_log_next = now + std::chrono::milliseconds(_multipath_config->log_interval_ms);
	multipath_log(_multipath_scheduler->state_line() + " batches=" + std::to_string(_multipath_batches)
	              + " dup_bytes=" + std::to_string(_multipath_duplicated_bytes)
	              + " retransmit_bytes=" + std::to_string(_multipath_retransmitted_bytes)
	              + " cache_bytes=" + std::to_string(_multipath_cache ? _multipath_cache->bytes() : 0)
	              + " cache_entries=" + std::to_string(_multipath_cache ? _multipath_cache->entries() : 0)
	              + " pending_bytes=" + std::to_string(_multipath_cache ? _multipath_cache->pending_bytes() : 0));
}

void wivrn::wivrn_connection::multipath_poll_secondary()
{
	if (not _multipath_secondary)
		return;

	// Someone else gave up on the path: POLLERR on the socket, or a send failure
	// acted on by the video path. The answer can no longer arrive.
	if (not secondary)
	{
		_multipath_secondary.reset();
		return;
	}

	const sockaddr_in6 * peer = &_multipath_secondary->peer;
	try
	{
		while (true)
		{
			auto [raw, addr] = secondary.receive_from_raw();
			if (raw.empty())
				break;
			auto & pending = *_multipath_secondary;
			++pending.datagrams;
			if (pending.peer_seen.empty())
				pending.peer_seen = multipath::address_to_text(addr);
			if (memcmp(&addr.sin6_addr, &peer->sin6_addr, sizeof(addr.sin6_addr)) != 0)
			{
				++pending.peer_mismatch;
				continue; // not this session's secondary path
			}

			bool is_handshake = false;
			try
			{
				is_handshake = std::holds_alternative<from_headset::handshake>(raw.deserialize<from_headset::packets>());
			}
			catch (const std::exception &)
			{
				// Stray or undecryptable datagram: count it, keep the session.
			}
			if (not is_handshake)
			{
				++pending.unusable;
				continue;
			}

			multipath_confirm_secondary(addr);
			return;
		}
	}
	catch (const std::exception & e)
	{
		// The socket is nonblocking, so running out of datagrams is the normal
		// way this loop ends; anything else is worth reporting once.
		int error = errno;
		if (auto * pending = _multipath_secondary ? &*_multipath_secondary : nullptr; pending && pending->first_error.empty())
		{
			if (error != EAGAIN && error != EWOULDBLOCK && error != EINTR)
				pending->first_error = e.what();
		}
	}

	// The poll loop gives up on the deadline; nothing to do after a drain that
	// found no handshake but wait for the next readable event.
}

void wivrn::wivrn_connection::multipath_confirm_secondary(const sockaddr_in6 & peer_address)
{
	std::string describe = _multipath_secondary ? _multipath_secondary->describe : std::string();
	std::string iface = _multipath_secondary ? _multipath_secondary->iface : std::string();
	_multipath_secondary.reset();

	const uint16_t port = secondary.local_port();
	try
	{
		secondary.connect(peer_address);
		// Answer on the new socket: the headset requires proof that the path
		// carries traffic in both directions before it uses it, because a UDP
		// submission on its own says nothing about delivery.
		secondary.send(to_headset::handshake{.stream_port = static_cast<int>(port)});
	}
	catch (const std::exception & e)
	{
		if (secondary)
			secondary = decltype(secondary)(-1);
		_uplink_path_index.store(-1);
		multipath_log(std::string("secondary path unusable: ") + e.what() + "; single link retained");
		return;
	}

	_multipath_scheduler->note_path_up(multipath::secondary, _multipath_config->initial_capacity_bps);
	_multipath_tx_ifaces[multipath::secondary] = safe_tx_iface(iface);
	_uplink_path_index.store(static_cast<int8_t>(multipath::primary));
	_multipath_batches = 0;
	_multipath_duplicated_bytes = 0;
	_multipath_retransmitted_bytes = 0;
	// Encoder threads read this without the send lock, so publish the path state
	// above before a batch can be planned on it.
	_multipath_active.store(true, std::memory_order_release);

	multipath_log("secondary up: " + describe + ":" + std::to_string(ntohs(peer_address.sin6_port)) + " mode="
	              + std::string(multipath::mode_name(_multipath_config->mode)));
}

void wivrn::wivrn_connection::multipath_abandon_secondary(const char * reason)
{
	if (not _multipath_secondary)
		return;

	const auto & pending = *_multipath_secondary;
	multipath_log(std::string("secondary path gave up; single link retained reason=") + reason
	              + " datagrams=" + std::to_string(pending.datagrams)
	              + " peer_mismatch=" + std::to_string(pending.peer_mismatch)
	              + " unusable=" + std::to_string(pending.unusable)
	              + " expected_peer=" + pending.describe
	              + " seen_peer=" + pending.peer_seen
	              + " first_error=" + pending.first_error);
	_multipath_secondary.reset();

	if (secondary)
		secondary = decltype(secondary)(-1);
	try
	{
		control.send(to_headset::multipath_reject{.reason = reason});
	}
	catch (const std::exception &)
	{
		// A lost reject only means the headset gives up on its own timeout.
	}
}

void wivrn::wivrn_connection::multipath_disable(const char * reason)
{
	_multipath_secondary.reset();
	if (secondary)
		secondary = decltype(secondary)(-1);
	_uplink_path_index.store(-1);
	_multipath_active = false;
	if (_multipath_scheduler)
		_multipath_scheduler->note_path_down(multipath::secondary);
	multipath_log(std::string("secondary path down: ") + reason + " "
	              + (_multipath_scheduler ? _multipath_scheduler->state_line() : std::string()));
}

void wivrn::wivrn_connection::handle_multipath_feedback(const from_headset::multipath_feedback & packet)
{
	std::lock_guard lock(_video_send_mutex);
	if (not _multipath_scheduler or not _multipath_cache)
		return;

	multipath::feedback fb;
	fb.seq = packet.seq;
	fb.paths = packet.paths;
	fb.nack_count = packet.nack_count;
	for (uint8_t i = 0; i < packet.nack_count && i < fb.nacks.size(); ++i)
		fb.nacks[i] = packet.nacks[i];

	const auto now = std::chrono::steady_clock::now();
	_multipath_scheduler->note_feedback(fb, now);

	multipath_log_state(now);

	// The receiver's current frame tells which frames can no longer contribute
	// to a decode, releasing the shard cache and its templates.
	uint64_t latest = 0;
	bool have_latest = false;
	for (const auto & path: packet.paths)
		if (path.has_last_frame)
		{
			have_latest = true;
			latest = std::max(latest, path.last_frame_idx);
		}
	if (have_latest)
	{
		_multipath_cache->note_frame_retired(latest);
		while (_templates.size() > _multipath_config->shard_cache_frames * 3)
			_templates.pop_front();
	}

	_multipath_nack_count = 0;
	for (uint8_t i = 0; i < packet.nack_count && i < _multipath_nacks.size(); ++i)
		_multipath_nacks[_multipath_nack_count++] = packet.nacks[i];

	if (auto up = _multipath_scheduler->uplink_path(); up)
		_uplink_path_index.store(static_cast<int8_t>(*up));
	else
		_uplink_path_index.store(-1);
}

std::optional<wivrn::multipath::path_index> wivrn::wivrn_connection::uplink_path() const
{
	if (not _multipath_active)
		return {};
	const auto index = _uplink_path_index.load();
	if (index < 0)
		return {};
	return static_cast<multipath::path_index>(index);
}

std::string wivrn::wivrn_connection::multipath_state() const
{
	if (not _multipath_scheduler)
		return std::string("mode=") + std::string(multipath::mode_name(multipath::mode::off));
	return _multipath_scheduler->state_line();
}

const wivrn::wivrn_connection::shard_template * wivrn::wivrn_connection::find_template(wivrn::multipath::shard_key key) const
{
	for (const auto & t: _templates)
		if (t.key == key)
			return &t;
	return nullptr;
}

void wivrn::wivrn_connection::remember_template(const to_headset::video_stream_data_shard & shard)
{
	if (not shard.view_info and not shard.timing_info)
		return;

	multipath::shard_key key{shard.stream_item_idx, shard.frame_idx, shard.shard_idx};
	for (auto & t: _templates)
		if (t.key == key)
		{
			t.view_info = shard.view_info;
			t.timing_info = shard.timing_info;
			return;
		}

	_templates.push_back(shard_template{key, shard.view_info, shard.timing_info});
	while (_templates.size() > _multipath_config->shard_cache_frames * 3)
		_templates.pop_front();
}

wivrn::to_headset::video_stream_data_shard wivrn::wivrn_connection::shard_from_cache(const wivrn::multipath::shard_cache::entry & entry) const
{
	to_headset::video_stream_data_shard shard;
	shard.stream_item_idx = entry.key.stream_idx;
	shard.frame_idx = entry.key.frame_idx;
	shard.shard_idx = entry.key.shard_idx;
	if (const auto * t = find_template(entry.key); t)
	{
		shard.view_info = t->view_info;
		shard.timing_info = t->timing_info;
	}
	auto & payload = const_cast<std::vector<uint8_t> &>(entry.payload);
	shard.payload = {payload.data(), payload.size()};
	return shard;
}

size_t wivrn::wivrn_connection::submit_cached(wivrn::multipath::path_index path,
                                             std::span<wivrn::multipath::shard_cache::entry *> entries,
                                             bool blocking,
                                             udp_batch_result * ledger,
                                             std::chrono::steady_clock::time_point now)
{
	if (entries.empty() or not _multipath_scheduler)
		return 0;

	auto socket = path == multipath::primary ? static_cast<UDP *>(&stream) : static_cast<UDP *>(&secondary);
	if (not socket)
		return 0;

	// deque: the serialized spans must stay valid across the submit, and
	// push_back must not move the elements.
	std::deque<to_headset::video_stream_data_shard> views;
	std::vector<serialization_packet> packets;
	packets.reserve(entries.size());
	for (auto * entry: entries)
	{
		views.push_back(shard_from_cache(*entry));
		packets.emplace_back();
		decltype(stream)::serialize(packets.back(), views.back());
	}

	// The submit call is timed so measured submission delay can be told apart
	// from the pacing penalty, which is only a projection.
	const auto send_started = std::chrono::steady_clock::now();
	auto sub = socket->send_many_counted(std::span(packets), blocking ? 0 : MSG_DONTWAIT);
	const auto send_returned = std::chrono::steady_clock::now();
	_multipath_scheduler->note_send_observed(path, uint64_t((send_returned - send_started) / std::chrono::microseconds(1)), send_returned);
	_multipath_scheduler->note_submitted(path, sub.bytes, now);
	// Retirement needs the frame the bytes belong to, and a flush of the
	// pending cache can span several frames.
	for (size_t i = 0; i < sub.submitted && i < entries.size(); ++i)
		if (i < sub.message_bytes.size() and sub.message_bytes[i])
			_multipath_scheduler->note_frame_bytes(path, entries[i]->key.frame_idx, sub.message_bytes[i]);

	size_t accepted = 0;
	for (size_t i = 0; i < sub.submitted && i < entries.size(); ++i)
	{
		_multipath_cache->mark_accepted(entries[i]->key);
		++accepted;
	}

	if (sub.error == EAGAIN or sub.error == ENOBUFS)
		_multipath_scheduler->note_stall(path, now);

	if (ledger)
	{
		ledger->submitted += sub.submitted;
		ledger->bytes += sub.bytes;
		ledger->calls += sub.calls;
		ledger->partials += sub.partials;
		if (sub.error and not ledger->error)
			ledger->error = sub.error;
	}

	if (accepted < entries.size() and sub.error and sub.error != EAGAIN and sub.error != ENOBUFS)
		throw std::system_error{sub.error, std::generic_category()};

	return accepted;
}

void wivrn::wivrn_connection::multipath_flush_pending(udp_batch_result & result,
                                                     std::chrono::steady_clock::time_point now,
                                                     bool allow_blocking)
{
	if (not _multipath_cache)
		return;

	auto pending = _multipath_cache->pending_mutable();
	if (pending.empty())
	{
		_multipath_pending_strikes = 0;
		return;
	}

	const auto path = _multipath_scheduler->best_path();
	// Repeated refusals fall back to the pre-multipath blocking submit, so a
	// stalled path cannot leave data stranded indefinitely.
	const bool blocking = allow_blocking and _multipath_pending_strikes >= 4;
	const auto accepted = submit_cached(path, pending, blocking, &result, now);
	if (accepted == 0)
		++_multipath_pending_strikes;
	else
		_multipath_pending_strikes = 0;
}

void wivrn::wivrn_connection::multipath_flush_retransmissions(udp_batch_result & /*result*/, std::chrono::steady_clock::time_point now)
{
	if (not _multipath_config or not _multipath_config->retransmit_enabled or _multipath_nack_count == 0)
		return;

	for (uint8_t i = 0; i < _multipath_nack_count && i < _multipath_nacks.size(); ++i)
	{
		const auto & nack = _multipath_nacks[i];
		if (auto deadline = _multipath_scheduler->frame_deadline(nack.stream_idx, nack.frame_idx); deadline and now > *deadline)
			continue; // the decoder has moved on; a late copy is only congestion

		auto candidates = _multipath_cache->missing_mutable(nack, _multipath_config->duplication_budget_bytes);
		if (candidates.empty())
			continue;

		uint64_t bytes = 0;
		for (const auto * entry: candidates)
			bytes += entry->payload.size() + 1 + sizeof(uint64_t);
		if (not _multipath_scheduler->retransmit_allowed(bytes, now))
			continue;

		const auto path = _multipath_scheduler->best_path();
		udp_batch_result ignored;
		try
		{
			submit_cached(path, candidates, false, &ignored, now);
		}
		catch (...)
		{
			// A retransmission must never fail the session: the shard is still
			// in the cache and the original loss accounting stands.
		}
		// Deliberately outside the R2 per-frame ledger: these are extra copies,
		// not additional shards of the frame.
		_multipath_retransmitted_bytes += ignored.bytes;
	}

	_multipath_nack_count = 0;
}

void wivrn::wivrn_connection::send_video_batch_multipath(std::span<to_headset::video_stream_data_shard> shards,
                                                         udp_batch_result & result,
                                                         std::chrono::steady_clock::time_point now)
{
	if (not _multipath_scheduler or not _multipath_cache or not _multipath_config)
		return;

	auto & sched = *_multipath_scheduler;
	const auto & cfg = *_multipath_config;

	multipath_flush_pending(result, now, true);
	multipath_flush_retransmissions(result, now);

	// Deferred from a non-video sender that the secondary refused: tearing the
	// path down here is safe because the scheduler lock is held.
	if (_multipath_send_failed.exchange(false))
		multipath_disable("stream send refused");

	std::vector<multipath::scheduler::shard_info> infos;
	infos.reserve(shards.size());
	for (const auto & shard: shards)
	{
		infos.push_back(multipath::scheduler::shard_info{
		        .stream_idx = shard.stream_item_idx,
		        .frame_idx = shard.frame_idx,
		        .shard_idx = shard.shard_idx,
		        .first = shard.shard_idx == 0,
		        .last = static_cast<bool>(shard.timing_info),
		        .wire_bytes = shard_wire_bytes(shard),
		});
		remember_template(shard);
	}

	for (const auto & info: infos)
		if (info.first)
			sched.note_frame_deadline(info.stream_idx, info.frame_idx, now + std::chrono::microseconds(cfg.target_deadline_us));

	// The encoder owns the payload storage and may recycle it as soon as this
	// call returns, so anything that could have to be sent again is copied.
	for (size_t i = 0; i < shards.size(); ++i)
	{
		const multipath::shard_key key{shards[i].stream_item_idx, shards[i].frame_idx, shards[i].shard_idx};
		if (_multipath_cache->find(key))
			continue;
		std::span<const uint8_t> payload{shards[i].payload.data(), shards[i].payload.size()};
		if (not _multipath_cache->store(key, payload, false))
		{
			multipath_flush_pending(result, now, true);
			_multipath_cache->store(key, payload, false);
		}
	}

	auto plan = sched.schedule(infos, now);

	std::array<std::vector<bool>, multipath::path_count> on_path;
	for (size_t p = 0; p < multipath::path_count; ++p)
	{
		on_path[p].assign(shards.size(), false);
		for (auto idx: plan.shards[p])
			on_path[p][idx] = true;
	}

	// Duplicated shards need storage of their own: the socket encrypts in place,
	// so one buffer cannot become two different datagrams.
	size_t arena_bytes = 0;
	for (auto idx: plan.shards[multipath::secondary])
		if (on_path[multipath::primary][idx])
			arena_bytes += shards[idx].payload.size();

	std::vector<uint8_t> arena;
	arena.reserve(arena_bytes);
	std::deque<to_headset::video_stream_data_shard> copies;

	std::array<std::vector<serialization_packet>, multipath::path_count> packets;
	std::array<std::vector<multipath::shard_key>, multipath::path_count> keys;
	std::array<std::vector<uint16_t>, multipath::path_count> order;
	for (size_t p = 0; p < multipath::path_count; ++p)
	{
		packets[p].reserve(plan.shards[p].size());
		keys[p].reserve(plan.shards[p].size());
		order[p].reserve(plan.shards[p].size());
		for (auto idx: plan.shards[p])
		{
			const auto * shard = &shards[idx];
			if (p == multipath::secondary and on_path[multipath::primary][idx])
			{
				copies.push_back(*shard);
				auto & copy = copies.back();
				const auto offset = arena.size();
				arena.insert(arena.end(), shard->payload.begin(), shard->payload.end());
				copy.payload = {arena.data() + offset, arena.data() + arena.size()};
				shard = &copy;
			}
			keys[p].push_back(multipath::shard_key{shard->stream_item_idx, shard->frame_idx, shard->shard_idx});
			order[p].push_back(idx);
			packets[p].emplace_back();
			decltype(stream)::serialize(packets[p].back(), *shard);
		}
	}

	std::vector<bool> counted(shards.size(), false);
	for (size_t p = 0; p < multipath::path_count; ++p)
	{
		if (packets[p].empty())
			continue;
		if (p == multipath::secondary and not secondary)
			continue; // stays pending in the cache and goes out on the primary

		auto socket = p == multipath::primary ? static_cast<UDP *>(&stream) : static_cast<UDP *>(&secondary);
		const auto send_started = std::chrono::steady_clock::now();
		auto sub = socket->send_many_counted(std::span(packets[p]), MSG_DONTWAIT);
		const auto send_returned = std::chrono::steady_clock::now();
		sched.note_send_observed(multipath::path_index(p), uint64_t((send_returned - send_started) / std::chrono::microseconds(1)), send_returned);
		sched.note_submitted(multipath::path_index(p), sub.bytes, now);
		sched.note_frame_bytes(multipath::path_index(p), shards.front().frame_idx, sub.bytes);

		for (size_t i = 0; i < sub.submitted and i < order[p].size(); ++i)
		{
			_multipath_cache->mark_accepted(keys[p][i]);
			// The R2 ledger counts each shard of the frame once, whatever number
			// of paths carried it.
			if (not counted[order[p][i]])
			{
				counted[order[p][i]] = true;
				result.submitted += 1;
				result.bytes += i < sub.message_bytes.size() ? sub.message_bytes[i] : 0;
			}
		}

		if (sub.submitted)
			sched.note_frame_submitted(shards.front().frame_idx, multipath::path_index(p), now);

		if (sub.error == EAGAIN or sub.error == ENOBUFS)
		{
			// Kernel refused the tail: those shards stay marked pending and the
			// next batch flushes them on whichever path is healthier now.
			sched.note_stall(multipath::path_index(p), now);
		}
		else if (sub.error)
		{
			if (p == multipath::primary)
				throw std::system_error{sub.error, std::generic_category()};
			multipath_disable("secondary submission error");
		}

		result.calls += sub.calls;
		result.partials += sub.partials;
	}

	for (size_t i = 0; i < shards.size(); ++i)
		if (on_path[multipath::primary][i] and on_path[multipath::secondary][i])
			_multipath_duplicated_bytes += infos[i].wire_bytes;

	multipath_log_state(now);
}
