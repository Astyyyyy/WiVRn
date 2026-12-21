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

#pragma once

#include "crypto.h"
#include "wivrn_multipath.h"
#include "wivrn_packets.h"
#include "wivrn_sockets.h"
#include <array>
#include <atomic>
#include <chrono>
#include <optional>
#include <poll.h>
#include <string>
#include <variant>
#include <vector>

using namespace wivrn;

class handshake_error : public std::exception
{
	std::string message;

public:
	const char * what() const noexcept override;
	handshake_error(std::string_view message);
};

class wivrn_session
{
public:
	using control_socket_t = typed_socket<TCP, to_headset::packets, from_headset::packets>;
	using stream_socket_t = typed_socket<UDP, to_headset::packets, from_headset::packets>;

private:
	control_socket_t control;
	stream_socket_t stream;
	// Secondary path socket, -1 when multipath is not active. Single-link
	// operation is unchanged whenever this socket is absent.
	stream_socket_t secondary{-1};

	// Stream AES material is needed a second time to bring the secondary socket
	// up with the same keys the primary path uses.
	struct stream_key_material
	{
		std::array<uint8_t, 16> key;
		std::array<uint8_t, 8> receive_iv_header;
		std::array<uint8_t, 8> send_iv_header;
	};
	std::optional<stream_key_material> _stream_keys;

	// Interface and address offered for the secondary path, kept so the socket
	// can be bound to it once the server answers.
	std::string _offered_local_address;
	uint8_t _multipath_mode = 0;
	bool _multipath_active = false;
	// Packets read while waiting for the secondary answer: the control socket is
	// shared, so nothing may be swallowed.
	std::vector<to_headset::packets> _control_backlog;
	// The server answers the secondary endpoint offer while the handshake is
	// still being waited for, where the visitor only looks for the handshake
	// packet. Without this the answer would be visited and dropped.
	std::optional<to_headset::packets> _multipath_answer;
	// The secondary socket is created and introduced, but the path is not used
	// until a datagram has actually arrived on it. The server can only answer
	// once its session loop is running, which needs this handshake to finish,
	// so waiting here for the answer would hold up the session that answers it.
	bool _multipath_pending_secondary = false;
	std::chrono::steady_clock::time_point _multipath_secondary_deadline{};
	// -1 keeps the primary socket; the receiver chooses this from delivery
	// evidence, not from what the sender decided.
	std::atomic<int8_t> _uplink_path{-1};

	void send_multipath_offer();
	void multipath_finish();

	std::atomic<uint64_t> bytes_sent_ = 0;
	std::atomic<uint64_t> bytes_received_ = 0;

	template <typename T>
	void handshake(T address, bool tcp_only, crypto::key & headset_keypair, std::function<std::string(int fd)> pin_enter);

public:
	std::variant<in_addr, in6_addr> address;

	wivrn_session(sockaddr_in6 address, bool tcp_only, crypto::key & headset_keypair, std::function<std::string(int fd)> pin_enter);
	wivrn_session(sockaddr_in address, bool tcp_only, crypto::key & headset_keypair, std::function<std::string(int fd)> pin_enter);
	wivrn_session(const wivrn_session &) = delete;
	wivrn_session & operator=(const wivrn_session &) = delete;

	template <typename T>
	void send_control(T && packet)
	{
		bytes_sent_ += control.send(std::forward<T>(packet));
	}

	bool use_secondary() const
	{
		return _multipath_active && secondary && _uplink_path.load() == static_cast<int8_t>(multipath::secondary);
	}

	template <typename T>
	void send_stream(T && packet)
	{
		if (use_secondary())
		{
			try
			{
				bytes_sent_ += secondary.send(std::forward<T>(packet));
				return;
			}
			catch (const std::exception &)
			{
				// The secondary is an extra path: uplink must never block or
				// fail because of it, so the primary carries the packet.
			}
		}

		if (stream)
			bytes_sent_ += stream.send(std::forward<T>(packet));
		else
			bytes_sent_ += control.send(std::forward<T>(packet));
	}

	// Pre-serialized batches (tracking and friends) follow the same choice.
	// send_many_raw only throws when the kernel accepted nothing, so falling
	// back here cannot duplicate part of a batch.
	size_t send_stream(std::span<serialization_packet> packets)
	{
		if (use_secondary())
		{
			try
			{
				return bytes_sent_ += secondary.send_many_raw(packets);
			}
			catch (const std::exception &)
			{
			}
		}

		if (stream)
			return bytes_sent_ += stream.send_many_raw(packets);
		return bytes_sent_ += control.send_many_raw(packets);
	}

	// Consumes the server's answer on the secondary socket: returns true when
	// this datagram finishes bring-up, in which case the caller must not show it
	// to the scene. Defined in the source, where the logging lives.
	bool secondary_confirmation(const to_headset::packets & packet);
	void multipath_secondary_timeout();

	template <typename T>
	int poll(T && visitor, std::chrono::milliseconds timeout)
	{
		// Collected before the descriptors below: a timeout closes the secondary,
		// and a stale descriptor would report an error on a closed socket.
		if (_multipath_pending_secondary && std::chrono::steady_clock::now() >= _multipath_secondary_deadline)
			multipath_secondary_timeout();

		auto visit = [&](auto && packet) {
			const bool answering = std::holds_alternative<to_headset::multipath_accept>(packet)
			                       || std::holds_alternative<to_headset::multipath_reject>(packet);
			if (answering and not _multipath_active and not _multipath_answer)
			{
				_multipath_answer = std::move(packet);
				return;
			}
			std::visit(std::forward<T>(visitor), std::forward<decltype(packet)>(packet));
		};

		pollfd fds[3] = {};
		fds[0].events = POLLIN;
		fds[0].fd = stream.get_fd();
		fds[1].events = POLLIN;
		fds[1].fd = control.get_fd();
		fds[2].events = POLLIN;
		fds[2].fd = secondary ? secondary.get_fd() : -1;

		if (not _control_backlog.empty())
		{
			for (auto & packet: _control_backlog)
				visit(std::move(packet));
			_control_backlog.clear();
		}

		// The receive path is recorded so shard delivery, duplication and
		// reordering can be attributed to the path that carried them.
		{
			multipath::path_scope scope(multipath::primary);
			while (auto packet = stream.receive_pending(&bytes_received_))
				visit(std::move(*packet));
		}
		if (secondary)
		{
			multipath::path_scope scope(multipath::secondary);
			while (auto packet = secondary.receive_pending(&bytes_received_))
			{
				if (secondary_confirmation(*packet))
					continue;
				visit(std::move(*packet));
			}
		}
		while (auto packet = control.receive_pending(&bytes_received_))
			visit(std::move(*packet));

		int r = ::poll(fds, std::size(fds), timeout.count());
		if (r < 0)
			throw std::system_error(errno, std::system_category());

		if (fds[0].revents & (POLLHUP | POLLERR))
			throw std::runtime_error("Error on stream socket");

		if (fds[1].revents & (POLLHUP | POLLERR))
			throw std::runtime_error("Error on control socket");

		if (fds[2].revents & (POLLHUP | POLLERR))
			throw std::runtime_error("Error on secondary stream socket");

		if (fds[0].revents & POLLIN)
		{
			multipath::path_scope scope(multipath::primary);
			auto packet = stream.receive(&bytes_received_);
			if (packet)
				visit(std::move(*packet));
		}

		if (fds[2].revents & POLLIN)
		{
			multipath::path_scope scope(multipath::secondary);
			auto packet = secondary.receive(&bytes_received_);
			if (packet && not secondary_confirmation(*packet))
				visit(std::move(*packet));
		}

		if (fds[1].revents & POLLIN)
		{
			auto packet = control.receive(&bytes_received_);
			if (packet)
				visit(std::move(*packet));
		}

		return r;
	}

	// Multipath is additive: without these, the client behaves exactly as before.
	bool multipath_active() const
	{
		return _multipath_active;
	}

	// Mode selected by the server: 0 off, 1 adaptive, 2 fixed split, 3 full
	// redundancy (see wivrn::multipath::mode).
	uint8_t multipath_mode() const
	{
		return _multipath_mode;
	}

	void set_uplink_path(int8_t path_index)
	{
		_uplink_path.store(path_index);
	}

	int8_t uplink_path() const
	{
		return _uplink_path.load();
	}

	// By value: typed_socket::send needs an rvalue to serialize in place, and
	// feedback packets are small enough that a copy is cheaper than the
	// bookkeeping a reference would require here.
	bool send_multipath_feedback(from_headset::multipath_feedback packet)
	{
		try
		{
			send_control(std::move(packet));
			return true;
		}
		catch (std::exception &)
		{
			return false;
		}
	}

	uint64_t bytes_received() const
	{
		return bytes_received_;
	}

	uint64_t bytes_sent() const
	{
		return bytes_sent_;
	}
};
