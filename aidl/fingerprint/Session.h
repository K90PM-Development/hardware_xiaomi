/*
 * Copyright (C) 2024 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once
#define LOG_TAG "android.hardware.biometrics.fingerprint-service.xiaomi"

#include <aidl/android/hardware/biometrics/fingerprint/BnSession.h>
#include <aidl/android/hardware/biometrics/fingerprint/ISessionCallback.h>
#include <android/log.h>
#include <atomic>
#include <condition_variable>
#include <hardware/hardware.h>
#include <log/log.h>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>
#ifndef IMPL_V2
#include "fingerprint.h"
#else
#include "fingerprint-v2.h"
#endif

#include "LockoutTracker.h"
#include "UdfpsHandler.h"

using ::aidl::android::hardware::biometrics::common::ICancellationSignal;
using ::aidl::android::hardware::biometrics::common::OperationContext;
using ::aidl::android::hardware::biometrics::fingerprint::PointerContext;
using ::aidl::android::hardware::keymaster::HardwareAuthToken;

namespace aidl::android::hardware::biometrics::fingerprint {

void onClientDeath(void* cookie);

class Session : public BnSession {
  public:
    Session(fingerprint_device_t* device, UdfpsHandler* udfpsHandler, int userId,
            std::shared_ptr<ISessionCallback> cb, LockoutTracker& lockoutTracker);
    ~Session() override;
    ndk::ScopedAStatus generateChallenge() override;
    ndk::ScopedAStatus revokeChallenge(int64_t challenge) override;
    ndk::ScopedAStatus enroll(const HardwareAuthToken& hat,
                              std::shared_ptr<ICancellationSignal>* out) override;
    ndk::ScopedAStatus authenticate(int64_t operationId,
                                    std::shared_ptr<ICancellationSignal>* out) override;
    ndk::ScopedAStatus detectInteraction(std::shared_ptr<ICancellationSignal>* out) override;
    ndk::ScopedAStatus enumerateEnrollments() override;
    ndk::ScopedAStatus removeEnrollments(const std::vector<int32_t>& enrollmentIds) override;
    ndk::ScopedAStatus getAuthenticatorId() override;
    ndk::ScopedAStatus invalidateAuthenticatorId() override;
    ndk::ScopedAStatus resetLockout(const HardwareAuthToken& hat) override;
    ndk::ScopedAStatus close() override;
    ndk::ScopedAStatus onPointerDown(int32_t pointerId, int32_t x, int32_t y, float minor,
                                     float major) override;
    ndk::ScopedAStatus onPointerUp(int32_t pointerId) override;
    ndk::ScopedAStatus onUiReady() override;
    ndk::ScopedAStatus authenticateWithContext(int64_t operationId, const OperationContext& context,
                                               std::shared_ptr<ICancellationSignal>* out) override;
    ndk::ScopedAStatus enrollWithContext(const HardwareAuthToken& hat,
                                         const OperationContext& context,
                                         std::shared_ptr<ICancellationSignal>* out) override;
    ndk::ScopedAStatus detectInteractionWithContext(
            const OperationContext& context, std::shared_ptr<ICancellationSignal>* out) override;
    ndk::ScopedAStatus onPointerDownWithContext(const PointerContext& context) override;
    ndk::ScopedAStatus onPointerUpWithContext(const PointerContext& context) override;
    ndk::ScopedAStatus onContextChanged(const OperationContext& context) override;
    ndk::ScopedAStatus onPointerCancelWithContext(const PointerContext& context) override;
    ndk::ScopedAStatus setIgnoreDisplayTouches(bool shouldIgnore) override;

    ndk::ScopedAStatus cancel();
    binder_status_t linkToDeath(AIBinder* binder);
    bool isClosed();
    void closeFromDeathCallback();
    void notify(const fingerprint_msg_t* msg);

  private:
    fingerprint_device_t* mDevice;
    LockoutTracker& mLockoutTracker;
    std::mutex mStateMutex;
    bool mClosed = false;
    std::atomic<bool> mHasActiveOperation{false};

    ndk::ScopedAStatus closeInternal(bool fromDeathCallback);

    // static ndk::ScopedAStatus ErrorFilter(int32_t error);
    static Error VendorErrorFilter(int32_t error, int32_t* vendorCode);
    static AcquiredInfo VendorAcquiredFilter(int32_t info, int32_t* vendorCode);

    bool checkSensorLockout();
    void clearLockout(bool clearAttemptCounter, std::optional<uint64_t> timerGen = std::nullopt);
    void startLockoutTimer(int64_t timeout);
    void stopLockoutTimer();

    // lockout timer
    std::mutex mLockoutMutex;
    std::condition_variable mLockoutCv;
    std::thread mLockoutTimerThread;
    uint64_t mLockoutTimerGeneration = 0;
    bool mIsLockoutTimerStarted = false;
    bool mIsLockoutTimerAborted = false;

#ifndef IMPL_V2
    std::mutex mEnumeratedMutex;
    std::vector<int32_t> mEnumeratedEnrollments;
#endif

    // The user ID for which this session was created.
    int32_t mUserId;

    // Callback for talking to the framework. This callback must only be called from non-binder
    // threads to prevent nested binder calls and consequently a binder thread exhaustion.
    // Practically, it means that this callback should always be called from the worker thread.
    std::shared_ptr<ISessionCallback> mCb;

    // Binder death handler.
    AIBinder_DeathRecipient* mDeathRecipient = nullptr;
    ndk::SpAIBinder mLinkedBinder;
    void* mDeathCookie = nullptr;

    UdfpsHandler* mUdfpsHandler;
};

}  // namespace aidl::android::hardware::biometrics::fingerprint
