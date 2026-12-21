#pragma once
#include <mutex>

namespace wivrn
{
// Keep returned decoders alive until the caller releases its decoder lock.
// Frames must be destroyed before their decoders; GPU-wait failure leaves
// both the selected frames and the active decoder set untouched.
template <typename Decoders, typename Frames, typename Mutex, typename Wait>
Decoders retire_decoder_images(Decoders & active, Frames & selected, Mutex & frames_mutex, Wait wait)
{
	wait();
	selected.fill(nullptr);
	Decoders retired;
	{
		std::lock_guard lock(frames_mutex);
		active.swap(retired);
	}
	return retired;
}
}
