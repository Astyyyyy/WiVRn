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

#include "wivrn_client.h"
#include "application.h"
#include "protocol_version.h"
#include "wivrn_multipath.h"
#include "wivrn_multipath_endpoint.h"
#include "secrets.h"
#include "smp.h"
#include "spdlog/common.h"
#include "utils/i18n.h"
#include "wivrn_packets.h"
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/ipv6.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <cstring>
#include <poll.h>
#include <spdlog/spdlog.h>
#include <stdexcept>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef IPTOS_DSCP_EF
// constant is not defined in Android ip.h
#define IPTOS_DSCP_EF 0xb8
#endif

using namespace std::chrono_literals;

const char * handshake_error::what() const noexcept
{
	return message.c_str();
}

handshake_error::handshake_error(std::string_view message) :
        message(message) {}

namespace
{
template <typename T>
void init_stream(T & stream)
{
	stream.set_receive_buffer_size(1024 * 1024 * 5);
}

auto & port(sockaddr_in & sa)
{
	return sa.sin_port;
}
auto & port(sockaddr_in6 & sa)
{
	return sa.sin6_port;
}

// Textual local address of the socket carrying the session, so its link is not
// offered as a second path that would just be the same path again.
std::optional<std::string> socket_local_address(int fd)
{
	sockaddr_storage storage{};
	socklen_t length = sizeof(storage);
	if (::getsockname(fd, reinterpret_cast<sockaddr *>(&storage), &length) < 0)
		return {};

	char buffer[INET6_ADDRSTRLEN]{};
	if (storage.ss_family == AF_INET6)
	{
		const auto * sin = reinterpret_cast<const sockaddr_in6 *>(&storage);
		if (!inet_ntop(AF_INET6, &sin->sin6_addr, buffer, sizeof(buffer)))
			return {};
		return std::string(buffer);
	}
	if (storage.ss_family == AF_INET)
	{
		const auto * sin = reinterpret_cast<const sockaddr_in *>(&storage);
		if (!inet_ntop(AF_INET, &sin->sin_addr, buffer, sizeof(buffer)))
			return {};
		return std::string(buffer);
	}
	return {};
}

// The client only needs an on/off switch; the scheduling parameters live on the
// server, which is the side that schedules the stream.
bool multipath_client_enabled()
{
	try
	{
		return wivrn::multipath::config::from_env().mode != wivrn::multipath::mode::off;
	}
	catch (const std::exception & e)
	{
		spdlog::warn("Ignoring invalid multipath configuration: {}", e.what());
		return false;
	}
}
} // namespace

template <typename T>
void wivrn_session::handshake(T address, bool tcp_only, crypto::key & headset_keypair, std::function<std::string(int fd)> pin_enter)
{
	// FIXME this comment
	// Wait for handshake on control socket,
	// then send ours on stream or control socket,
	// finally wait for second server handshake

	pollfd fds{};
	fds.events = POLLIN;
	fds.fd = control.get_fd();

	auto receive = [&](std::optional<std::chrono::seconds> timeout = std::nullopt) {
		std::chrono::steady_clock::time_point timeout_abs{};
		if (timeout)
			timeout_abs = std::chrono::steady_clock::now() + *timeout;

		while (true)
		{
			auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(timeout_abs - std::chrono::steady_clock::now());
			int r = ::poll(&fds, 1, std::max<int>(ms.count(), 100));
			if (r < 0)
				throw std::system_error(errno, std::system_category());

			if (r > 0 && (fds.revents & POLLIN))
			{
				auto packet = control.receive();
				if (not packet)
					continue;

				return std::move(*packet);
			}

			if (std::chrono::steady_clock::now() >= timeout_abs)
				throw std::runtime_error(_("Timeout"));
		}
	};

	send_control(from_headset::crypto_handshake{
	        .protocol_version = wivrn::protocol_version,
	        .public_key = headset_keypair.public_key(),
	        .name = application::get_hmd_traits().model_name(),
	});

	to_headset::crypto_handshake crypto_handshake = std::get<to_headset::crypto_handshake>(receive(10s));

	std::string pin = "000000";
	switch (crypto_handshake.state)
	{
		case to_headset::crypto_handshake::crypto_state::encryption_disabled: {
			spdlog::info("Encryption is disabled on server");

			send_control(from_headset::crypto_handshake{});

			to_headset::handshake h{std::get<to_headset::handshake>(receive(10s))};
			if (h.stream_port > 0 && !tcp_only)
			{
				stream = decltype(stream)();

				port(address) = htons(h.stream_port);

				stream.connect(address);
				init_stream(stream);
			}
			break;
		}

		case to_headset::crypto_handshake::crypto_state::pin_needed:
			pin = pin_enter(control.get_fd());

			// Check the PIN
			try
			{
				crypto::smp pin_check;

				auto msg1 = pin_check.step1(pin);
				send_control(from_headset::pin_check_1{msg1});

				auto msg2 = std::get<to_headset::pin_check_2>(receive(10s)).message;

				auto msg3 = pin_check.step3(msg2);
				send_control(from_headset::pin_check_3{msg3});

				auto msg4 = std::get<to_headset::pin_check_4>(receive(10s)).message;
				bool pin_match = pin_check.step5(msg4);

				if (not pin_match)
					throw std::runtime_error(_("Incorrect PIN"));
			}
			catch (crypto::smp_cheated &)
			{
				throw std::runtime_error(_("Unable to check PIN"));
			}

			[[fallthrough]];

		case to_headset::crypto_handshake::crypto_state::client_already_paired: {
			spdlog::info("Using pin \"{}\"", pin);

			crypto::key server_key = crypto::key::from_public_key(crypto_handshake.public_key);
			secrets s{headset_keypair, server_key, pin};
			control.set_aes_key_and_ivs(s.control_key, s.control_iv_to_headset, s.control_iv_from_headset);

			// Confirm that encryption is set up
			send_control(from_headset::crypto_handshake{});

			to_headset::handshake h{std::get<to_headset::handshake>(receive(10s))};
			if (h.stream_port > 0 && !tcp_only)
			{
				stream = decltype(stream)();

				stream.set_aes_key_and_ivs(s.stream_key, s.stream_iv_header_to_headset, s.stream_iv_header_from_headset);
				_stream_keys = stream_key_material{
				        .key = s.stream_key,
				        .receive_iv_header = s.stream_iv_header_to_headset,
				        .send_iv_header = s.stream_iv_header_from_headset,
				};
				port(address) = htons(h.stream_port);
				stream.connect(address);
				init_stream(stream);
			}
			break;
		}

		case to_headset::crypto_handshake::crypto_state::pairing_disabled:
			spdlog::info("Pairing is disabled on server");
			throw std::runtime_error(_("Pairing is disabled on server"));

		case to_headset::crypto_handshake::crypto_state::incompatible_version:
			spdlog::error("Incompatible protocol versions");
			throw std::runtime_error(_("Incompatible server version"));
	}

	// The offer must precede the stream handshake so the server can read it on
	// the control socket while it is still setting the session up. A failure
	// here leaves the session single-link, exactly as before this feature.
	if (stream && multipath_client_enabled())
		send_multipath_offer();

	// may be on control socket if forced TCP
	send_stream(from_headset::handshake{});

	// Wait for second handshake
	auto timeout = std::chrono::steady_clock::now() + 10s;
	while (true)
	{
		if (poll([](const auto && packet) { return std::is_same_v<std::remove_cvref_t<decltype(packet)>, to_headset::handshake>; }, 100ms))
		{
			multipath_finish();
			return;
		}

		if (std::chrono::steady_clock::now() >= timeout)
			throw std::runtime_error(_("Timeout"));

		// If using stream socket, the handshake might be lost
		if (stream)
		{
			stream.send(from_headset::handshake{});
		}
	}
}

wivrn_session::wivrn_session(sockaddr_in6 address, bool tcp_only, crypto::key & headset_keypair, std::function<std::string(int fd)> pin_enter) :
        control(address), stream(-1), address(address.sin6_addr)
{
	try
	{
		handshake(address, tcp_only, headset_keypair, pin_enter);
	}
	catch (std::exception & e)
	{
		throw handshake_error{e.what()};
	}
}

wivrn_session::wivrn_session(sockaddr_in address, bool tcp_only, crypto::key & headset_keypair, std::function<std::string(int fd)> pin_enter) :
        control(address), stream(-1), address(address.sin_addr)
{
	try
	{
		handshake(address, tcp_only, headset_keypair, pin_enter);
	}
	catch (std::exception & e)
	{
		throw handshake_error{e.what()};
	}
}

void wivrn_session::send_multipath_offer()
{
	try
	{
		const auto primary_local = socket_local_address(control.get_fd());

		for (const auto & endpoint: multipath::enumerate_endpoints())
		{
			// The link already carrying the session is not a second path, and
			// the server rejects such an offer anyway.
			if (primary_local && multipath::same_link(*primary_local, endpoint.address, endpoint.prefix_length))
				continue;

			_offered_local_address = endpoint.address;
			send_control(from_headset::multipath_offer{
			        .interface_name = endpoint.interface_name,
			        .local_address = endpoint.address,
			        .prefix_length = endpoint.prefix_length,
			});
			spdlog::info("Multipath: offering {} ({})", endpoint.interface_name, endpoint.address);
			return;
		}

		spdlog::info("Multipath: no second usable endpoint, staying single-link");
	}
	catch (const std::exception & e)
	{
		_offered_local_address.clear();
		spdlog::info("Multipath: offer failed ({}), staying single-link", e.what());
	}
}

void wivrn_session::multipath_finish()
{
	if (_offered_local_address.empty())
		return;

	auto timed_out = [](std::chrono::steady_clock::time_point deadline) {
		return std::chrono::steady_clock::now() >= deadline;
	};

	try
	{
		std::optional<to_headset::multipath_accept> accept;
		if (_multipath_answer)
		{
			if (auto * accepted = std::get_if<to_headset::multipath_accept>(&*_multipath_answer))
				accept = *accepted;
			else if (auto * rejected = std::get_if<to_headset::multipath_reject>(&*_multipath_answer))
				spdlog::info("Multipath: server rejected the secondary path ({}), single link retained", rejected->reason);
			_multipath_answer.reset();
			if (not accept)
			{
				_offered_local_address.clear();
				return;
			}
		}
		// The server allows two seconds for the whole secondary bring-up, so do
		// not give up on its answer before it has had a chance to send one.
		const auto accept_deadline = std::chrono::steady_clock::now() + 3s;
		int accept_polls = 0;
		int accept_readable = 0;
		while (not accept && not timed_out(accept_deadline))
		{
			pollfd pfd{control.get_fd(), POLLIN, 0};
			int r = ::poll(&pfd, 1, 100);
			if (r < 0)
			{
				if (errno == EINTR)
					continue;
				spdlog::info("Multipath: control socket unusable while waiting for the secondary answer ({}), single link retained",
				             std::strerror(errno));
				_offered_local_address.clear();
				return;
			}
			if (not (pfd.revents & POLLIN))
			{
				++accept_polls;
				continue;
			}
			++accept_polls;
			++accept_readable;

			// TCP::receive_pending only returns frames that were already read
			// from the socket, so after poll reports readability the answer is
			// still in the kernel. Read exactly one frame there (a second read
			// would report EAGAIN) and then drain whatever else is buffered.
			for (auto packet = control.receive(); packet; packet = control.receive_pending())
			{
				if (auto * accepted = std::get_if<to_headset::multipath_accept>(&*packet))
				{
					accept = *accepted;
					break;
				}
				if (auto * rejected = std::get_if<to_headset::multipath_reject>(&*packet))
				{
					spdlog::info("Multipath: server rejected the secondary path ({}), single link retained", rejected->reason);
					_offered_local_address.clear();
					return;
				}
				// Anything else belongs to the session; do not swallow it.
				_control_backlog.push_back(std::move(*packet));
			}
		}

		if (not accept)
		{
			spdlog::info("Multipath: no answer for the secondary endpoint after {} readable of {} control polls, single link retained",
			             accept_readable, accept_polls);
			_offered_local_address.clear();
			return;
		}

		const auto server_endpoint = multipath::parse_address(accept->server_address);
		const auto local_endpoint = multipath::parse_address(_offered_local_address);
		if (not server_endpoint or not local_endpoint or accept->port == 0)
		{
			spdlog::info("Multipath: unusable secondary endpoint, single link retained");
			_offered_local_address.clear();
			return;
		}

		auto secondary_socket = decltype(secondary)();
		init_stream(secondary_socket);
		secondary_socket.set_send_buffer_size(1024 * 1024 * 5);
		// Nonblocking: a congested secondary path must not hold up the tracking
		// thread, which sends the headset's own uplink.
		secondary_socket.set_nonblocking(true);

		// The host is reached over IPv4 on the offered link, so the dual stack
		// must be asked for rather than inherited from the system default.
		secondary_socket.set_v6only(false);

		// Bound to the offered address so the server can attribute the
		// datagrams to this session, and so the path really is the offered one.
		auto bind_address = *local_endpoint;
		bind_address.sin6_port = 0;
		secondary_socket.bind(bind_address);

		if (_stream_keys)
			secondary_socket.set_aes_key_and_ivs(_stream_keys->key,
			                                     _stream_keys->receive_iv_header,
			                                     _stream_keys->send_iv_header);

		auto server_address = *server_endpoint;
		server_address.sin6_port = htons(accept->port);
		secondary_socket.connect(server_address);
		// A nonblocking socket can refuse the submission outright, and one the
		// kernel accepted is still not proof of delivery, so the path stays
		// unused until a datagram has been seen arriving on it.
		size_t hello_bytes = 0;
		std::string hello_error;
		try
		{
			hello_bytes = secondary_socket.send(from_headset::handshake{});
		}
		catch (const std::exception & e)
		{
			hello_error = e.what();
		}

		if (hello_bytes == 0)
		{
			spdlog::info("Multipath: secondary path submitted no handshake to {}:{} ({}), single link retained",
			             accept->server_address,
			             accept->port,
			             hello_error.empty() ? "nothing submitted" : hello_error);
			_offered_local_address.clear();
			return;
		}

		// The server answers as soon as its session loop reads this socket, and
		// that loop cannot start before this handshake has finished, so waiting
		// here for the answer would hold up the thing being waited on. Twenty
		// seconds is far more than session setup needs, and an idle extra socket
		// costs a descriptor and nothing else.
		_multipath_pending_secondary = true;
		_multipath_secondary_deadline = std::chrono::steady_clock::now() + 20s;
		_multipath_mode = accept->mode;
		secondary = std::move(secondary_socket);
		spdlog::info("Multipath: secondary socket up on {} port {} mode {}, awaiting its first delivery ({} handshake bytes submitted)",
		             accept->server_address,
		             accept->port,
		             unsigned(accept->mode),
		             hello_bytes);
	}
	catch (const std::exception & e)
	{
		if (secondary)
			secondary = decltype(secondary)(-1);
		_multipath_active = false;
		_multipath_pending_secondary = false;
		_offered_local_address.clear();
		spdlog::info("Multipath: secondary path unavailable ({}), single link retained", e.what());
	}
}

bool wivrn_session::secondary_confirmation(const to_headset::packets & packet)
{
	if (not _multipath_pending_secondary or not std::holds_alternative<to_headset::handshake>(packet))
		return false;

	// Arrival is the only evidence that counts: the path carries traffic in both
	// directions now, so the scheduler and the receiver tracker may use it.
	_multipath_pending_secondary = false;
	_multipath_active = true;
	spdlog::info("Multipath: secondary path confirmed by a delivery on it, mode {}", unsigned(_multipath_mode));
	return true;
}

void wivrn_session::multipath_secondary_timeout()
{
	_multipath_pending_secondary = false;
	if (secondary)
		secondary = decltype(secondary)(-1);
	spdlog::info("Multipath: nothing arrived on the secondary socket, single link retained");
}
