/* Experimental capture allocation policy. No Vulkan calls or device state. */
#pragma once
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace wivrn::v4l2
{
inline unsigned parse_output_limit(const char * value, unsigned capacity = 8)
{
 if (!value) return capacity;
 unsigned limit=0;
 const std::string_view text(value);
 const auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),limit);
 if (error != std::errc() || end != text.data()+text.size() || limit<1 || limit>capacity)
  throw std::runtime_error("WIVRN_V4L2_OUTPUT_LIMIT must be between 1 and the allocated OUTPUT count");
 return limit;
}
inline unsigned parse_capture_active(const char * value)
{
 if (!value) return 0;
 unsigned depth=0;const std::string_view text(value);
 const auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),depth);
 if(error!=std::errc() || end!=text.data()+text.size() || depth>32)
  throw std::runtime_error("WIVRN_V4L2_CAPTURE_ACTIVE must be 0 (all) or 1..32");
 return depth;
}
enum class capture_allocation_backend { v4l2, vulkan };
inline capture_allocation_backend parse_allocation_backend(const char * value)
{
	if (!value || std::string_view(value) == "v4l2") return capture_allocation_backend::v4l2;
	if (std::string_view(value) == "vulkan") return capture_allocation_backend::vulkan;
	throw std::runtime_error("Unsupported WIVRN_V4L2_ALLOCATION; expected v4l2 or vulkan");
}
// Moved unchanged from the validated QC10C import implementation.
constexpr uint64_t align_up(uint64_t value, uint64_t alignment)
{
	return (value + alignment - 1) / alignment * alignment;
}
constexpr uint64_t tp10_stride(uint64_t width)
{
	return align_up(align_up(width, 192) * 4 / 3, 256);
}
constexpr uint64_t tp10_chroma_offset(uint64_t width, uint64_t height)
{
	const auto stride = tp10_stride(width);
	const auto scanlines = align_up(height, 16);
	const auto meta_stride = align_up((width + 47) / 48, 64);
	const auto meta_scanlines = align_up((height + 3) / 4, 16);
	return stride * scanlines + align_up(meta_stride * meta_scanlines, 4096);
}
constexpr uint64_t export_allocation_size(uint64_t requirements, uint64_t sizeimage, uint64_t alignment, bool dedicated_required = false)
{
	if (!alignment) throw std::runtime_error("Zero Vulkan allocation alignment");
	if (dedicated_required && requirements < sizeimage)
		throw std::runtime_error("Vulkan dedicated image requirement is smaller than V4L2 sizeimage");
	return dedicated_required ? requirements : align_up(std::max(requirements, sizeimage), alignment);
}
inline void require_export_capabilities(bool exportable, bool compatible, unsigned planes)
{
	if (!exportable || !compatible || planes != 2)
		throw std::runtime_error("Vulkan-owned capture requires exportable DMA-BUF and a compatible two-plane DRM modifier");
}
inline void validate_export_layout(uint64_t y_offset, uint64_t uv_offset, uint64_t y_pitch,
                                   uint64_t uv_pitch, uint64_t expected_uv, uint64_t expected_pitch,
                                   uint64_t fd_size, uint64_t required_size,
                                   bool qcom_compressed = false)
{
	// Turnip may report zero offsets for both UBWC memory planes,
	// despite consuming explicit offsets during image construction.
	const bool offsets_match =
	    y_offset == 0 &&
	    (uv_offset == expected_uv ||
	     (qcom_compressed && uv_offset == 0));

	if (!offsets_match || y_pitch != expected_pitch || uv_pitch != expected_pitch)
		throw std::runtime_error(
		    "Vulkan-owned capture plane layout does not match V4L2:"
		    " y_offset=" + std::to_string(y_offset) +
		    " uv_offset=" + std::to_string(uv_offset) +
		    " y_pitch=" + std::to_string(y_pitch) +
		    " uv_pitch=" + std::to_string(uv_pitch) +
		    " expected_uv=" + std::to_string(expected_uv) +
		    " expected_pitch=" + std::to_string(expected_pitch));
	if (fd_size < required_size || fd_size > UINT32_MAX || uv_offset >= fd_size)
		throw std::runtime_error("Vulkan exported DMA-BUF size is incompatible with V4L2 capture");
}
static_assert(tp10_stride(1152) == 1536);
static_assert(tp10_chroma_offset(1152, 4352) == 6754304);
}
