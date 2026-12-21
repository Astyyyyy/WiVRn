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

#include "decoder.h"
#include "wivrn_multipath.h"
#include "wivrn_packets.h"

#include <memory>
#include <optional>
#include <vector>
#include <vulkan/vulkan_raii.hpp>

namespace xr
{
class instance;
}

namespace scenes
{
class stream;
}

namespace wivrn
{

class shard_accumulator
{
	std::shared_ptr<decoder> decoder_;

public:
	using data_shard = wivrn::to_headset::video_stream_data_shard;
	struct shard_set
	{
		size_t min_for_reconstruction = -1;
		std::vector<std::optional<data_shard>> data;
		void reset(uint64_t frame_index);
		bool empty() const;

		// What a submission did to this frame: a second copy of a shard that is
		// already here is a multipath duplicate, and a shard landing below one
		// already received is a reordering. Both are reported to the sender, so
		// the transport must not lose the distinction by returning an empty
		// optional as it used to.
		struct insert_result
		{
			std::optional<uint16_t> accepted;
			bool duplicate = false;
			bool out_of_order = false;
		};

		insert_result insert(data_shard &&, xr::instance & instance);

		// Shards still missing from the frame being assembled, once its last
		// shard has arrived and the expected count is known. Up to 64 holes are
		// described per report, bit set meaning missing.
		std::optional<wivrn::multipath::nack> missing_shards() const;

		wivrn::from_headset::feedback feedback{};

		explicit shard_set(uint8_t stream_index);
		shard_set(const shard_set &) = default;
		shard_set(shard_set &&) = default;
		shard_set & operator=(const shard_set &) = default;
		shard_set & operator=(shard_set &&) = default;

		uint64_t frame_index() const
		{
			return feedback.frame_index;
		}

	private:
		uint16_t _highest_seen = 0;
		bool _have_highest = false;

	public:

private:
	shard_set current;
	shard_set next;
	std::weak_ptr<scenes::stream> weak_scene;
	xr::instance & instance;

public:
	explicit shard_accumulator(
	        vk::raii::Device & device,
	        vk::raii::PhysicalDevice & physical_device,
	        xr::instance & instance,
	        uint32_t vk_queue_family_index,
	        const wivrn::to_headset::video_stream_description & description,
	        std::weak_ptr<scenes::stream> scene,
	        uint8_t stream_index) :
	        decoder_(decoder::make(device, physical_device, vk_queue_family_index, description, stream_index, scene, this)),
	        current(stream_index),
	        next(stream_index),
	        weak_scene(scene),
	        instance(instance)
	{
		next.reset(1);
	}

	// Outcome of delivering one shard, for the multipath receiver. The scene
	// owns the per-path counters, the accumulator owns the frame window.
	struct delivery_report
	{
		uint64_t frame_idx = 0;
		uint8_t stream_idx = 0;
		bool duplicate = false;
		bool out_of_order = false;
		bool dropped_old_frame = false;
	};

	void push_shard(wivrn::to_headset::video_stream_data_shard &&, delivery_report * report = nullptr);

	// Retransmission candidates for the frame this decoder is assembling.
	std::optional<wivrn::multipath::nack> current_gap() const;

	vk::Sampler sampler()
	{
		return decoder_->sampler();
	}

	using blit_handle = decoder::blit_handle;

private:
	void try_submit_frame(std::optional<uint16_t> shard_idx);
	void try_submit_frame(uint16_t shard_idx);
	void send_feedback(wivrn::from_headset::feedback & feedback);
	void advance();
};
} // namespace wivrn
