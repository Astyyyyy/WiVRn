/*
 * WiVRn VR streaming
 * Copyright (C) 2022-2023  Guillaume Meunier <guillaume.meunier@centraliens.net>
 * Copyright (C) 2022-2023  Patrick Nicolas <patricknicolas@laposte.net>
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

#include "shard_accumulator.h"
#include "scenes/stream.h" // IWYU pragma: keep
#include "spdlog/spdlog.h"
#include "xr/instance.h"

namespace wivrn
{

using namespace wivrn::to_headset;
using shard_set = shard_accumulator::shard_set;
using data_shard = shard_accumulator::data_shard;

shard_set::shard_set(uint8_t stream_index)
{
	feedback.stream_index = stream_index;
}

void shard_set::reset(uint64_t frame_index)
{
	min_for_reconstruction = -1;
	data.clear();
	_highest_seen = 0;
	_have_highest = false;

	uint8_t stream_index = feedback.stream_index;
	feedback = {};
	feedback.frame_index = frame_index;
	feedback.stream_index = stream_index;
}

bool shard_set::empty() const
{
	return data.empty();
}

static bool is_complete(const shard_set & shards)
{
	const auto & frame = shards.data;
	if (frame.empty())
		return false;
	if (not(frame.back() and frame.back()->timing_info))
		return false;
	for (const auto & shard: frame)
		if (not shard)
			return false;
	return true;
}

shard_set::insert_result shard_set::insert(data_shard && shard, xr::instance & instance)
{
	if (empty())
		feedback.received_first_packet = instance.now();

	auto idx = shard.shard_idx;
	// A shard landing below one already stored means the two paths delivered the
	// frame out of order, which the sender needs to see to price reordering in.
	const bool late = _have_highest and idx < _highest_seen;

	if (idx >= data.size())
		data.resize(idx + 1);
	if (data[idx])
		return {.duplicate = true, .out_of_order = late};
	data[idx] = std::move(shard);
	if (not _have_highest or idx > _highest_seen)
	{
		_highest_seen = idx;
		_have_highest = true;
	}
	return {.accepted = idx, .out_of_order = late};
}

std::optional<wivrn::multipath::nack> shard_set::missing_shards() const
{
	if (data.empty())
		return {};

	// The number of shards in a frame is only known once the shard carrying the
	// frame timing has arrived; before that, a hole is just a shard in flight.
	if (not(data.back() and data.back()->timing_info))
		return {};

	size_t first = 0;
	while (first < data.size() and data[first])
		++first;
	if (first >= data.size())
		return {};

	const size_t last = std::min(data.size(), first + 64);
	wivrn::multipath::nack n;
	n.stream_idx = feedback.stream_index;
	n.frame_idx = feedback.frame_index;
	n.first_missing = uint16_t(first);
	for (size_t idx = first; idx < last; ++idx)
		if (not data[idx])
			n.bitmap |= uint64_t(1) << (idx - first);
	n.described = uint16_t(last - first);

	if (n.bitmap == 0)
		return {};
	return n;
}

static void debug_why_not_sent(const shard_set & shards)
{
	const auto & frame = shards.data;
	if (frame.empty())
	{
		spdlog::info("frame {} was not sent because no shard was received", shards.frame_index());
		return;
	}
	int frame_idx = -1;
	size_t data = 0;
	size_t missing = 0;
	for (const auto & shard: frame)
	{
		if (shard)
		{
			frame_idx = shard->frame_idx;
			++data;
		}
		else
			++missing;
	}

	bool end = frame.back() and frame.back()->timing_info;
	spdlog::info("frame {} was not sent with {} data shards, {}{} missing", frame_idx, data, end ? "" : "at least ", missing);
}

void shard_accumulator::advance()
{
	std::swap(current, next);
	next.reset(current.frame_index() + 1);
}

std::optional<wivrn::multipath::nack> shard_accumulator::current_gap() const
{
	return current.missing_shards();
}

void shard_accumulator::push_shard(video_stream_data_shard && shard, delivery_report * report)
{
	assert(current.frame_index() + 1 == next.frame_index());

	// shard is moved from in the branches below, so record what the receiver
	// has to report about this delivery first.
	const uint64_t delivered_frame = shard.frame_idx;
	const uint8_t delivered_stream = shard.stream_item_idx;

	auto frame_diff = shard.frame_idx - current.frame_index();
	if (shard.frame_idx < current.frame_index())
	{
		// frame is in the past, drop it
		spdlog::info("Drop shard for old frame {} (current {})", shard.frame_idx, current.frame_index());
		if (report)
		{
			report->frame_idx = delivered_frame;
			report->stream_idx = delivered_stream;
			report->dropped_old_frame = true;
		}
	}
	else if (frame_diff == 0)
	{
		auto inserted = current.insert(std::move(shard), instance);
		if (report)
		{
			report->frame_idx = delivered_frame;
			report->stream_idx = delivered_stream;
			report->duplicate = inserted.duplicate;
			report->out_of_order = inserted.out_of_order;
		}
		try_submit_frame(inserted.accepted);
	}
	else if (frame_diff == 1)
	{
		next.insert(std::move(shard), instance);
		if (report)
		{
			report->frame_idx = delivered_frame;
			report->stream_idx = delivered_stream;
		}
		if (is_complete(next))
		{
			debug_why_not_sent(current);
			send_feedback(current.feedback);

			advance();

			try_submit_frame(0);
		}
	}
	else if (frame_diff == 2)
	{
		debug_why_not_sent(current);
		send_feedback(current.feedback);

		advance();

		push_shard(std::move(shard), report);
	}
	else
	{
		// We have lost more than one frame
		send_feedback(current.feedback);
		send_feedback(next.feedback);

		current.reset(shard.frame_idx);
		next.reset(shard.frame_idx + 1);

		push_shard(std::move(shard), report);
	}
}

void shard_accumulator::try_submit_frame(std::optional<uint16_t> shard_idx)
{
	if (shard_idx)
		try_submit_frame(*shard_idx);
}

void shard_accumulator::try_submit_frame(uint16_t shard_idx)
{
	auto & data_shards = current.data;

	for (size_t idx = 0; idx < shard_idx; ++idx)
		if (not data_shards[idx])
			return;

	uint16_t last_idx = shard_idx + 1;
	for (size_t size = data_shards.size();
	     last_idx < size and data_shards[last_idx];
	     ++last_idx)
	{
	}

	std::vector<std::span<const uint8_t>> payload;
	payload.reserve(last_idx - shard_idx);
	for (size_t idx = shard_idx; idx < last_idx; ++idx)
		payload.emplace_back(data_shards[idx]->payload);

	bool frame_complete = last_idx == data_shards.size() and data_shards.back()->timing_info;
	decoder_->push_data(payload, data_shards[shard_idx]->frame_idx, not frame_complete);

	if (not frame_complete)
		return;

	current.feedback.received_last_packet = instance.now();
	current.feedback.sent_to_decoder = current.feedback.received_last_packet;
	data_shard::timing_info_t timing_info = data_shards.back()->timing_info.value_or(data_shard::timing_info_t{});
	current.feedback.encode_begin = timing_info.encode_begin;
	current.feedback.encode_end = timing_info.encode_end;
	current.feedback.send_begin = timing_info.send_begin;
	current.feedback.send_end = timing_info.send_end;

	if (not data_shards.front()->view_info)
	{
		spdlog::warn("first shard has no view_info");
		return;
	}

	// Try to extract a frame
	decoder_->frame_completed(current.feedback, *data_shards.front()->view_info);

	send_feedback(current.feedback);

	advance();
}

void shard_accumulator::send_feedback(wivrn::from_headset::feedback & feedback)
{
	if (not feedback.received_last_packet)
		feedback.received_first_packet = instance.now();
	auto scene = weak_scene.lock();
	if (scene)
		scene->send_feedback(feedback);
}
} // namespace wivrn
