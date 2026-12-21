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

#include "stream.h"

#include "application.h"
#include "utils/i18n.h"
#include "utils/named_thread.h"
#include "wivrn_multipath.h"

#include <algorithm>
#include <spdlog/spdlog.h>
#include <uni_algo/case.h>
#include <utility>

// Multipath is receiver-driven: the headset is the only side that can see what
// each path actually delivered, so it accounts for every shard and reports that
// evidence to the sender on the reliable control socket.
void scenes::stream::multipath_configure()
{
	_multipath_active = network_session->multipath_active();
	if (not _multipath_active)
		return;

	try
	{
		const auto cfg = wivrn::multipath::config::from_env();
		_multipath_feedback_interval_us = cfg.feedback_interval_us;
		_multipath_uplink_steering = cfg.uplink_steering;
		_multipath_log_interval_us = cfg.log_interval_ms * 1000;

		wivrn::multipath::receiver_selector::config selector_cfg;
		selector_cfg.sample_interval_us = cfg.feedback_interval_us;
		selector_cfg.switch_ratio = cfg.uplink_switch_ratio;
		selector_cfg.confirm_samples = cfg.uplink_confirm_samples;
		_multipath_selector = wivrn::multipath::receiver_selector(selector_cfg);

		_multipath_tracker.set_deadline_threshold_us(cfg.target_deadline_us);

		spdlog::info("Multipath: receiver accounting active, feedback every {} us, deadline {} us",
		             cfg.feedback_interval_us, cfg.target_deadline_us);
	}
	catch (const std::exception & e)
	{
		spdlog::warn("Ignoring invalid multipath configuration: {}", e.what());
	}
}

void scenes::stream::multipath_note_shard(wivrn::multipath::path_index path,
                                          const wivrn::shard_accumulator::delivery_report & report,
                                          uint64_t wire_bytes,
                                          bool frame_complete)
{
	const auto now = std::chrono::steady_clock::now();

	// A shard from a frame already decoded proves nothing about capacity, but it
	// does prove the path is still delivering.
	if (not report.dropped_old_frame)
		_multipath_tracker.record(path, wire_bytes, report.duplicate, report.out_of_order, report.frame_idx, frame_complete, now);
	_multipath_selector.note_arrival(path, wire_bytes, now);

	if (not frame_complete || report.duplicate)
		return;

	if (report.stream_idx >= decoders.size() or not decoders[report.stream_idx].decoder)
		return;

	// The frame is assembled; ask for what is missing while the decoder can
	// still use it. Reports expire with the next feedback, so a shard that is
	// genuinely gone is not requested forever.
	if (auto gap = decoders[report.stream_idx].decoder->current_gap())
	{
		_multipath_tracker.note_frame_gap(path, *gap);
		_multipath_tracker.note_missing(path, uint64_t(std::popcount(gap->bitmap)));
	}
	else
		_multipath_tracker.note_frame_complete(path, report.frame_idx, now);
}

void scenes::stream::multipath_send_feedback()
{
	const auto now = std::chrono::steady_clock::now();
	if (_multipath_last_feedback.time_since_epoch().count() != 0)
	{
		const auto elapsed_us = uint64_t(std::max<int64_t>(0, (now - _multipath_last_feedback) / std::chrono::microseconds(1)));
		if (elapsed_us < _multipath_feedback_interval_us)
			return;
	}
	_multipath_last_feedback = now;

	_multipath_selector.note_sample(now);

	const auto fb = _multipath_tracker.build_feedback(++_multipath_feedback_seq);

	// What the receiver actually saw per path: the sender's estimates mean
	// nothing if the delivered split is not this.
	if (_multipath_log_interval_us != 0 && now >= _multipath_log_next)
	{
		_multipath_log_next = now + std::chrono::microseconds(_multipath_log_interval_us);
		std::string state = "Multipath: receiver";
		for (const auto & c: _multipath_tracker.counters())
			state += " p{" + std::to_string(c.delivered_shards) + "/" + std::to_string(c.delivered_bytes)
			         + "B/dup" + std::to_string(c.duplicate_shards) + "/reorder" + std::to_string(c.reorder_events)
			         + "/missing" + std::to_string(c.missing_shards) + "}";
		// Assembly spread is measured entirely on this clock, so unlike the
		// sender's turnaround sample it carries no feedback hop: it is the
		// direct measure of what splitting a frame over two paths costs, and
		// late/spread_frames is the deadline-miss rate against the transport's
		// own target.
		const auto spread = _multipath_tracker.spread_stats();
		state += " spread{p50=" + std::to_string(spread.spread.p50) + "/p95=" + std::to_string(spread.spread.p95)
		         + "/p99=" + std::to_string(spread.spread.p99) + "/max=" + std::to_string(spread.spread.max)
		         + "us over " + std::to_string(spread.spread_frames) + " frames, late "
		         + std::to_string(spread.late_frames) + "}";
		state += " uplink=" + std::to_string(int(_multipath_selector.selected()));
		spdlog::info("{}", state);
	}

	wivrn::from_headset::multipath_feedback packet;
	packet.seq = fb.seq;
	packet.paths = fb.paths;
	packet.nack_count = fb.nack_count;
	for (uint8_t i = 0; i < fb.nack_count && i < packet.nacks.size(); ++i)
		packet.nacks[i] = fb.nacks[i];

	if (network_session->send_multipath_feedback(packet) && _multipath_uplink_steering)
		network_session->set_uplink_path(static_cast<int8_t>(_multipath_selector.selected()));
}

void scenes::stream::process_packets()
{
#ifdef __ANDROID__
	application::instance().setup_jni();
#endif
	multipath_configure();

	while (state_ != state::shutdown)
	{
		try
		{
			network_session->poll(*this, std::chrono::milliseconds(500));

			// The secondary path is confirmed once the session loop is running,
			// which is after this loop starts, so the receiver has to notice it
			// rather than only sampling the state here at startup. Without this
			// the headset accounts for nothing and sends no feedback, and the
			// sender then schedules against a receiver that never answers.
			if (not _multipath_active)
				multipath_configure();

			if (_multipath_active)
				multipath_send_feedback();
		}
		catch (std::exception & e)
		{
			spdlog::info("Exception in network thread, exiting: {}", e.what());
			exit();
		}
	}
}

void scenes::stream::operator()(to_headset::server_message && message)
{
	switch (message.kind)
	{
		case to_headset::server_message::kind::toast:
		case to_headset::server_message::kind::toast_urgent: {
			auto toast = gui_toast.lock();
			toast->emplace(message.msg, message.kind == to_headset::server_message::kind::toast_urgent);

			gui_status_last_change = instance.now();
			break;
		}

		case to_headset::server_message::kind::error: {
			auto queue = stream_error_queue.lock();
			queue->emplace(std::move(message.msg));

			break;
		}
	}
}

void scenes::stream::operator()(to_headset::video_stream_data_shard && shard)
{
	std::shared_lock lock(decoder_mutex);
	uint8_t idx = shard.stream_item_idx;
	if (idx >= decoders.size() or not decoders[idx].decoder)
	{
		// We don't know (yet?) about this stream, ignore packet
		return;
	}

	// Account for the delivery before the shard is moved into the accumulator:
	// the socket that carried it is recorded per receive batch, and the shard
	// that carries the frame timing is what closes a frame on that path.
	const auto receive_path = wivrn::multipath::current_receive_path;
	const bool frame_complete = bool(shard.timing_info);
	const uint64_t wire_bytes = wivrn::serialized_size(shard) + 1 + sizeof(uint64_t);

	wivrn::shard_accumulator::delivery_report report;
	decoders[idx].decoder->push_shard(std::move(shard), &report);

	if (_multipath_active)
		multipath_note_shard(receive_path, report, wire_bytes, frame_complete);
}

void scenes::stream::operator()(to_headset::feature_control && control)
{
	switch (control.f)
	{
		case wivrn::to_headset::feature_control::hid_input:
			hid_forwarding = control.state;
			if (not control.state and (application::get_config().forward_keyboard or application::get_config().forward_mouse or application::get_config().forward_gamepad))
			{
				auto toast = gui_toast.lock();
				toast->emplace(_("The server does not allow forwarded input devices"), true);
				gui_status_last_change = instance.now();
			}
			return;
		case wivrn::to_headset::feature_control::microphone:
			if (audio_handle)
				audio_handle->set_mic_state(control.state);
			return;
	}
}

void scenes::stream::operator()(to_headset::audio_stream_description && desc)
{
	audio_handle.emplace(desc, *network_session, instance);
}

void scenes::stream::operator()(to_headset::video_stream_description && desc)
{
	setup(desc);

	if (not tracking_thread)
	{
		tracking_thread = utils::named_thread("tracking_thread", &stream::tracking, this);
	}
}

void scenes::stream::operator()(to_headset::refresh_rate_change && rate)
{
	spdlog::info("refresh rate change request: {}", rate.hz);
	session.set_refresh_rate(rate.hz);
	std::shared_lock lock(decoder_mutex);
	if (video_stream_description)
		video_stream_description->refresh_rate = rate.hz;
}

void scenes::stream::operator()(to_headset::stream_tab_change && tab)
{
	next_gui_status = tab.tab;
}

void scenes::stream::operator()(to_headset::timesync_query && query)
{
	network_session->send_stream(from_headset::timesync_response{
	        .query = query.query,
	        .response = instance.now(),
	});
}

void scenes::stream::operator()(audio_data && data)
{
	if (audio_handle)
		(*audio_handle)(std::move(data));
}

void scenes::stream::send_feedback(const wivrn::from_headset::feedback & feedback)
{
	try
	{
		network_session->send_control(wivrn::from_headset::feedback{feedback});
	}
	catch (std::exception & e)
	{
		spdlog::warn("Exception while sending feedback packet: {}", e.what());
	}
}

void scenes::stream::operator()(to_headset::application_list && l)
{
	apps(std::move(l));
}

void scenes::stream::operator()(to_headset::application_icon && icon)
{
	apps(std::move(icon));
}

void scenes::stream::operator()(to_headset::running_applications && apps)
{
	*running_applications.lock() = std::move(apps);
}

void scenes::stream::start_application(std::string appid)
{
	network_session->send_control(wivrn::from_headset::start_app{
	        .app_id = std::move(appid),
	});
}
