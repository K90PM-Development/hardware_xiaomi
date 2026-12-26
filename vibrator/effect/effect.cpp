/*
 * Copyright (c) 2020, The Linux Foundation. All rights reserved.
 * Copyright (C) 2022-2023 The LineageOS Project
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *     * Redistributions of source code must retain the above copyright
 *       notice, this list of conditions and the following disclaimer.
 *     * Redistributions in binary form must reproduce the above
 *       copyright notice, this list of conditions and the following
 *       disclaimer in the documentation and/or other materials provided
 *       with the distribution.
 *     * Neither the name of The Linux Foundation nor the names of its
 *       contributors may be used to endorse or promote products derived
 *       from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 * OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 * IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * Changes from Qualcomm Innovation Center are provided under the following license:
 * Copyright (c) 2022-2023 Qualcomm Innovation Center, Inc. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 */

#define LOG_TAG "libqtivibratoreffect.xiaomi"

#include <aidl/android/hardware/vibrator/CompositePrimitive.h>
#include <aidl/android/hardware/vibrator/Effect.h>
#include <android-base/logging.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <mutex>
#include <unordered_map>
#include <vector>

#include "effect.h"

using aidl::android::hardware::vibrator::CompositePrimitive;
using aidl::android::hardware::vibrator::Effect;

namespace {

const uint32_t kDefaultPlayRateHz = 24000;
const uint16_t kPrimitiveMask = (1 << 15);

std::mutex sEffectMutex;
std::unordered_map<uint32_t, effect_stream> sEffectStreams;
std::unordered_map<uint32_t, std::vector<int8_t>> sEffectFifoData;

const int8_t kSilence[10] = {};
const effect_stream kNoopStream(0, sizeof(kSilence), kDefaultPlayRateHz, kSilence);

Effect primitiveToEffect(CompositePrimitive primitive) {
    switch (primitive) {
        case CompositePrimitive::THUD:
            return Effect::THUD;
        case CompositePrimitive::LIGHT_TICK:
        case CompositePrimitive::LOW_TICK:
            return Effect::TICK;
        default:
            return Effect::CLICK;
    }
}

std::unique_ptr<effect_stream> readEffectStreamFromFile(uint32_t uniqueEffectId) {
    std::filesystem::path filePath;

    uint32_t effectId = uniqueEffectId & ~kPrimitiveMask;

    if ((uniqueEffectId & kPrimitiveMask) != 0) {
        filePath = "/vendor/etc/vibrator/primitive_effect_" + std::to_string(effectId) + ".bin";
    } else {
        filePath = "/vendor/etc/vibrator/effect_" + std::to_string(effectId) + ".bin";
    }

    LOG(VERBOSE) << "Reading fifo data for effect " << effectId << " from " << filePath;

    std::ifstream data(filePath, std::ios::in | std::ios::binary);
    if (!data.is_open()) {
        LOG(ERROR) << "Failed to open " << filePath << " for effect " << effectId;
        return nullptr;
    }

    std::error_code ec;
    const auto rawFileSize = std::filesystem::file_size(filePath, ec);
    if (ec || rawFileSize == 0 || rawFileSize > std::numeric_limits<uint32_t>::max()) {
        LOG(ERROR) << "Invalid file size for " << filePath << " (error: " << ec.message()
                   << ", size: " << rawFileSize << ")";
        return nullptr;
    }
    const std::uint32_t fileSize = static_cast<std::uint32_t>(rawFileSize);

    std::vector<int8_t> fifoData(fileSize);
    data.read(reinterpret_cast<char*>(fifoData.data()), fileSize);
    if (!data || static_cast<std::size_t>(data.gcount()) != fileSize) {
        LOG(ERROR) << "Failed to read fifo data from " << filePath;
        return nullptr;
    }

    auto result = sEffectFifoData.emplace(uniqueEffectId, std::move(fifoData));

    return std::make_unique<effect_stream>(effectId, fileSize, kDefaultPlayRateHz,
                                           result.first->second.data());
}

std::unique_ptr<effect_stream> duplicateEffect(const effect_stream* effectStream,
                                               uint32_t newEffectId) {
    if (!effectStream || !effectStream->data || effectStream->length == 0 ||
        effectStream->length > std::numeric_limits<uint32_t>::max() / 4) {
        return nullptr;
    }
    const std::uint32_t newEffectLength = effectStream->length * 4;
    std::vector<int8_t> fifoData(newEffectLength);

    std::copy(effectStream->data, effectStream->data + effectStream->length, fifoData.begin());
    std::copy(effectStream->data, effectStream->data + effectStream->length,
              fifoData.begin() + newEffectLength - effectStream->length);

    auto result = sEffectFifoData.emplace(newEffectId, std::move(fifoData));

    return std::make_unique<effect_stream>(newEffectId, newEffectLength, kDefaultPlayRateHz,
                                           result.first->second.data());
}

const struct effect_stream* getEffectStreamLocked(uint32_t effectId) {
    auto it = sEffectStreams.find(effectId);
    if (it != sEffectStreams.end()) {
        return &it->second;
    }

    std::unique_ptr<effect_stream> newEffectStream = readEffectStreamFromFile(effectId);

    if (newEffectStream) {
        auto result = sEffectStreams.emplace(effectId, *newEffectStream);
        return &result.first->second;
    } else if (effectId == (uint32_t)Effect::DOUBLE_CLICK) {
        LOG(VERBOSE) << "Could not get double click effect, duplicating click effect";
        const effect_stream* clickStream = getEffectStreamLocked((uint32_t)Effect::CLICK);
        if (clickStream) {
            newEffectStream = duplicateEffect(clickStream, (uint32_t)Effect::DOUBLE_CLICK);
            if (newEffectStream) {
                auto result = sEffectStreams.emplace(effectId, *newEffectStream);
                return &result.first->second;
            }
        }
    } else if ((effectId & kPrimitiveMask) != 0) {
        auto primitive = static_cast<CompositePrimitive>(effectId & ~kPrimitiveMask);
        const effect_stream* stream =
                primitive == CompositePrimitive::NOOP
                        ? &kNoopStream
                        : getEffectStreamLocked((uint32_t)primitiveToEffect(primitive));
        if (stream) {
            auto result = sEffectStreams.emplace(effectId, *stream);
            return &result.first->second;
        }
    } else if (effectId != (uint32_t)Effect::CLICK) {
        LOG(VERBOSE) << "Could not get effect " << effectId << ", falling back to click effect";
        return getEffectStreamLocked((uint32_t)Effect::CLICK);
    }

    return nullptr;
}

}  // namespace

const struct effect_stream* get_effect_stream(uint32_t effectId) {
    std::lock_guard<std::mutex> lock(sEffectMutex);
    return getEffectStreamLocked(effectId);
}
