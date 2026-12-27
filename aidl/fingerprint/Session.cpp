/*
 * Copyright (C) 2024-2025 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <chrono>
#include <cinttypes>
#include <format>

#include "Legacy2Aidl.h"
#include "Session.h"

#include "CancellationSignal.h"

namespace aidl::android::hardware::biometrics::fingerprint {

namespace {
struct DeathCookie {
    std::weak_ptr<Session> session;
};

void onClientUnlinked(void* cookie) {
    delete static_cast<DeathCookie*>(cookie);
}
}  // namespace

void onClientDeath(void* cookie) {
    ALOGI("FingerprintService has died");
    auto* deathCookie = static_cast<DeathCookie*>(cookie);
    if (!deathCookie) {
        return;
    }
    auto session = deathCookie->session.lock();
    if (session && !session->isClosed()) {
        session->closeFromDeathCallback();
    }
}

Session::Session(fingerprint_device_t* device, UdfpsHandler* udfpsHandler, int userId,
                 std::shared_ptr<ISessionCallback> cb, LockoutTracker& lockoutTracker)
    : mDevice(device),
      mLockoutTracker(lockoutTracker),
      mUserId(userId),
      mCb(std::move(cb)),
      mUdfpsHandler(udfpsHandler) {
    mDeathRecipient = AIBinder_DeathRecipient_new(onClientDeath);
    if (mDeathRecipient) {
        AIBinder_DeathRecipient_setOnUnlinked(mDeathRecipient, onClientUnlinked);
    } else {
        ALOGE("Failed to create AIBinder_DeathRecipient");
    }

    if (mDevice && mDevice->set_active_group) {
        auto path = std::format("/data/vendor_de/{}/fpdata/", userId);
        int err = mDevice->set_active_group(mDevice, mUserId, path.c_str());
        if (err != 0) {
            ALOGE("set_active_group failed: %d", err);
        }
    }
}

Session::~Session() {
    stopLockoutTimer();
    AIBinder_DeathRecipient* deathRecipient = nullptr;
    ndk::SpAIBinder linkedBinder;
    void* deathCookie = nullptr;
    {
        std::lock_guard<std::mutex> lock(mStateMutex);
        mClosed = true;
        deathRecipient = mDeathRecipient;
        mDeathRecipient = nullptr;
        linkedBinder = std::move(mLinkedBinder);
        deathCookie = mDeathCookie;
        mDeathCookie = nullptr;
    }
    if (deathRecipient) {
        if (linkedBinder.get() != nullptr) {
            AIBinder_unlinkToDeath(linkedBinder.get(), deathRecipient, deathCookie);
        }
        AIBinder_DeathRecipient_delete(deathRecipient);
    }
}

ndk::ScopedAStatus Session::generateChallenge() {
#ifndef IMPL_V2
    if (!mDevice || !mDevice->pre_enroll) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    uint64_t challenge = mDevice->pre_enroll(mDevice);
    if (mCb) {
        mCb->onChallengeGenerated(challenge);
    }
#else
    if (!mDevice || !mDevice->generate_challenge) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    uint64_t challenge = mDevice->generate_challenge(mDevice);
#endif
    ALOGI("generateChallenge: %" PRIu64, challenge);

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::revokeChallenge(int64_t challenge) {
    ALOGI("revokeChallenge: %" PRId64, challenge);

#ifndef IMPL_V2
    if (!mDevice || !mDevice->post_enroll) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    mDevice->post_enroll(mDevice);
    if (mCb) {
        mCb->onChallengeRevoked(challenge);
    }
#else
    if (!mDevice || !mDevice->revoke_challenge) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    mDevice->revoke_challenge(mDevice, challenge);
#endif

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::enroll(const HardwareAuthToken& hat,
                                   std::shared_ptr<ICancellationSignal>* out) {
    if (isClosed() || !mDevice || !mDevice->enroll) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    hw_auth_token_t authToken;
    translate(hat, authToken);
    mHasActiveOperation = true;
#ifndef IMPL_V2
    int error = mDevice->enroll(mDevice, &authToken, mUserId, 60);
#else
    int error = mDevice->enroll(mDevice, &authToken);
#endif
    if (error) {
        mHasActiveOperation = false;
        ALOGE("enroll failed: %d", error);
        if (mCb) {
            mCb->onError(Error::UNABLE_TO_PROCESS, error);
        }
    }

    *out = SharedRefBase::make<CancellationSignal>(ref<Session>());
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::authenticate(int64_t operationId,
                                         std::shared_ptr<ICancellationSignal>* out) {
    if (isClosed()) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    if (checkSensorLockout()) {
        *out = SharedRefBase::make<CancellationSignal>(ref<Session>());
        return ndk::ScopedAStatus::ok();
    }
    if (!mDevice || !mDevice->authenticate) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    mHasActiveOperation = true;
#ifndef IMPL_V2
    int error = mDevice->authenticate(mDevice, operationId, mUserId);
#else
    int error = mDevice->authenticate(mDevice, operationId);
#endif
    if (error) {
        mHasActiveOperation = false;
        ALOGE("authenticate failed: %d", error);
        if (mCb) {
            mCb->onError(Error::UNABLE_TO_PROCESS, error);
        }
    }

    *out = SharedRefBase::make<CancellationSignal>(ref<Session>());
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::detectInteraction(std::shared_ptr<ICancellationSignal>* out) {
    ALOGD("Detect interaction is not supported");
    if (mCb) {
        mCb->onError(Error::UNABLE_TO_PROCESS, 0 /* vendorCode */);
    }

    *out = SharedRefBase::make<CancellationSignal>(ref<Session>());
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::enumerateEnrollments() {
    if (!mDevice || !mDevice->enumerate) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    int error = mDevice->enumerate(mDevice);
    if (error) {
        ALOGE("enumerate failed: %d", error);
    }

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::removeEnrollments(const std::vector<int32_t>& enrollmentIds) {
    ALOGI("removeEnrollments, size: %zu", enrollmentIds.size());
    if (!mDevice || !mDevice->remove) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }

#ifndef IMPL_V2
    for (int32_t fid : enrollmentIds) {
        int error = mDevice->remove(mDevice, mUserId, fid);
        if (error) {
            ALOGE("remove failed: %d", error);
        }
    }
#else
    std::vector<uint32_t> fids(enrollmentIds.begin(), enrollmentIds.end());
    int error = mDevice->remove(mDevice, fids.data(), static_cast<uint32_t>(fids.size()));
    if (error) {
        ALOGE("Failed to remove enrollments: %d", error);
    }
#endif
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::getAuthenticatorId() {
    if (!mDevice || !mDevice->get_authenticator_id) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    uint64_t auth_id = mDevice->get_authenticator_id(mDevice);
    ALOGI("getAuthenticatorId: %" PRIu64, auth_id);
#ifndef IMPL_V2
    if (mCb) {
        mCb->onAuthenticatorIdRetrieved(auth_id);
    }
#endif
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::invalidateAuthenticatorId() {
#ifndef IMPL_V2
    if (!mDevice || !mDevice->get_authenticator_id) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    uint64_t auth_id = mDevice->get_authenticator_id(mDevice);
    if (mCb) {
        mCb->onAuthenticatorIdInvalidated(auth_id);
    }
#else
    if (!mDevice || !mDevice->invalidate_authenticator_id) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    uint64_t auth_id = mDevice->invalidate_authenticator_id(mDevice);
#endif
    ALOGI("invalidateAuthenticatorId: %" PRIu64, auth_id);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::resetLockout(const HardwareAuthToken& hat) {
    if (isClosed()) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
#ifdef IMPL_V2
    if (!mDevice || !mDevice->reset_lockout) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    hw_auth_token_t authToken;
    translate(hat, authToken);

    int resetResult = mDevice->reset_lockout(mDevice, &authToken);
    if (resetResult != 0) {
        ALOGE("Failed to reset lockout: %d", resetResult);
        return ndk::ScopedAStatus::fromServiceSpecificError(resetResult);
    }
#else
    (void)hat;
    stopLockoutTimer();
    clearLockout(true);
#endif

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onPointerDown(int32_t /*pointerId*/, int32_t x, int32_t y, float minor,
                                          float major) {
    if (mUdfpsHandler) {
        mUdfpsHandler->onFingerDown(x, y, minor, major);
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onPointerUp(int32_t /*pointerId*/) {
    if (mUdfpsHandler) {
        mUdfpsHandler->onFingerUp();
    }

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onUiReady() {
    // TODO: stub

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::authenticateWithContext(
        int64_t operationId, const common::OperationContext& /*context*/,
        std::shared_ptr<common::ICancellationSignal>* out) {
    return authenticate(operationId, out);
}

ndk::ScopedAStatus Session::enrollWithContext(const keymaster::HardwareAuthToken& hat,
                                              const common::OperationContext& /*context*/,
                                              std::shared_ptr<common::ICancellationSignal>* out) {
    return enroll(hat, out);
}

ndk::ScopedAStatus Session::detectInteractionWithContext(
        const common::OperationContext& /*context*/,
        std::shared_ptr<common::ICancellationSignal>* out) {
    return detectInteraction(out);
}

ndk::ScopedAStatus Session::onPointerDownWithContext(const PointerContext& context) {
    return onPointerDown(context.pointerId, context.x, context.y, context.minor, context.major);
}

ndk::ScopedAStatus Session::onPointerUpWithContext(const PointerContext& context) {
    return onPointerUp(context.pointerId);
}

ndk::ScopedAStatus Session::onContextChanged(const common::OperationContext& /*context*/) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onPointerCancelWithContext(const PointerContext& context) {
    return onPointerUp(context.pointerId);
}

ndk::ScopedAStatus Session::setIgnoreDisplayTouches(bool /*shouldIgnore*/) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::cancel() {
    if (isClosed()) {
        return ndk::ScopedAStatus::ok();
    }
    bool wasActive = mHasActiveOperation.exchange(false);
    if (mUdfpsHandler) {
        mUdfpsHandler->cancel();
    }

    if (!mDevice || !mDevice->cancel) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }

    int ret = mDevice->cancel(mDevice);

    if (ret == 0) {
        if (!wasActive && mCb) {
            mCb->onError(Error::CANCELED, 0);
        }
        return ndk::ScopedAStatus::ok();
    }

    return ndk::ScopedAStatus::fromServiceSpecificError(ret);
}

ndk::ScopedAStatus Session::close() {
    return closeInternal(false);
}

void Session::closeFromDeathCallback() {
    closeInternal(true);
}

ndk::ScopedAStatus Session::closeInternal(bool fromDeathCallback) {
    AIBinder_DeathRecipient* deathRecipient = nullptr;
    ndk::SpAIBinder linkedBinder;
    void* deathCookie = nullptr;
    {
        std::lock_guard<std::mutex> lock(mStateMutex);
        if (mClosed) {
            return ndk::ScopedAStatus::ok();
        }
        mClosed = true;
        if (!fromDeathCallback) {
            deathRecipient = mDeathRecipient;
            mDeathRecipient = nullptr;
            linkedBinder = std::move(mLinkedBinder);
            deathCookie = mDeathCookie;
            mDeathCookie = nullptr;
        }
    }

    stopLockoutTimer();

    if (mHasActiveOperation.exchange(false)) {
        if (mUdfpsHandler) {
            mUdfpsHandler->cancel();
        }
        if (mDevice && mDevice->cancel) {
            mDevice->cancel(mDevice);
        }
    }

    if (!fromDeathCallback && mCb) {
        mCb->onSessionClosed();
    }

    if (deathRecipient) {
        if (linkedBinder.get() != nullptr) {
            AIBinder_unlinkToDeath(linkedBinder.get(), deathRecipient, deathCookie);
        }
        AIBinder_DeathRecipient_delete(deathRecipient);
    }

    return ndk::ScopedAStatus::ok();
}

binder_status_t Session::linkToDeath(AIBinder* binder) {
    if (!binder) {
        return STATUS_BAD_VALUE;
    }
    AIBinder_DeathRecipient* oldRecipient = nullptr;
    ndk::SpAIBinder oldBinder;
    void* oldCookie = nullptr;
    binder_status_t status = STATUS_OK;
    {
        std::lock_guard<std::mutex> lock(mStateMutex);
        if (mClosed || !mDeathRecipient) {
            return STATUS_INVALID_OPERATION;
        }
        if (mLinkedBinder.get() != nullptr) {
            oldRecipient = mDeathRecipient;
            oldBinder = std::move(mLinkedBinder);
            oldCookie = mDeathCookie;
            mDeathCookie = nullptr;
        }
        auto* cookie = new DeathCookie{ref<Session>()};
        status = AIBinder_linkToDeath(binder, mDeathRecipient, cookie);
        // On error, AIBinder_linkToDeath already invokes onClientUnlinked(cookie).
        if (status == STATUS_OK) {
            AIBinder_incStrong(binder);
            mLinkedBinder.set(binder);
            mDeathCookie = cookie;
        }
    }
    if (oldBinder.get() != nullptr && oldRecipient != nullptr) {
        AIBinder_unlinkToDeath(oldBinder.get(), oldRecipient, oldCookie);
    }
    return status;
}

bool Session::isClosed() {
    std::lock_guard<std::mutex> lock(mStateMutex);
    return mClosed;
}

// Translate from errors returned by traditional HAL (see fingerprint.h) to
// AIDL-compliant Error
Error Session::VendorErrorFilter(int32_t error, int32_t* vendorCode) {
    *vendorCode = 0;

    switch (error) {
        case FINGERPRINT_ERROR_HW_UNAVAILABLE:
            return Error::HW_UNAVAILABLE;
        case FINGERPRINT_ERROR_UNABLE_TO_PROCESS:
            return Error::UNABLE_TO_PROCESS;
        case FINGERPRINT_ERROR_TIMEOUT:
            return Error::TIMEOUT;
        case FINGERPRINT_ERROR_NO_SPACE:
            return Error::NO_SPACE;
        case FINGERPRINT_ERROR_CANCELED:
            return Error::CANCELED;
        case FINGERPRINT_ERROR_UNABLE_TO_REMOVE:
            return Error::UNABLE_TO_REMOVE;
        case FINGERPRINT_ERROR_LOCKOUT:
            // Lockout is reported through lockout callbacks in notify().
            return Error::UNKNOWN;
        default:
            if (error >= FINGERPRINT_ERROR_VENDOR_BASE) {
                // vendor specific code.
                *vendorCode = error - FINGERPRINT_ERROR_VENDOR_BASE;
                return Error::VENDOR;
            }
    }
    ALOGE("Unknown error from fingerprint vendor library: %d", error);
    return Error::UNABLE_TO_PROCESS;
}

// Translate acquired messages returned by traditional HAL (see fingerprint.h)
// to AIDL-compliant AcquiredInfo
AcquiredInfo Session::VendorAcquiredFilter(int32_t info, int32_t* vendorCode) {
    *vendorCode = 0;

    switch (info) {
        case FINGERPRINT_ACQUIRED_GOOD:
            return AcquiredInfo::GOOD;
        case FINGERPRINT_ACQUIRED_PARTIAL:
            return AcquiredInfo::PARTIAL;
        case FINGERPRINT_ACQUIRED_INSUFFICIENT:
            return AcquiredInfo::INSUFFICIENT;
        case FINGERPRINT_ACQUIRED_IMAGER_DIRTY:
            return AcquiredInfo::SENSOR_DIRTY;
        case FINGERPRINT_ACQUIRED_TOO_SLOW:
            return AcquiredInfo::TOO_SLOW;
        case FINGERPRINT_ACQUIRED_TOO_FAST:
            return AcquiredInfo::TOO_FAST;
        case FINGERPRINT_ACQUIRED_DETECTED:
            return AcquiredInfo::START;
        default:
            if (info >= FINGERPRINT_ACQUIRED_VENDOR_BASE) {
                // vendor specific code.
                *vendorCode = info - FINGERPRINT_ACQUIRED_VENDOR_BASE;
                return AcquiredInfo::VENDOR;
            }
    }
    ALOGE("Unknown acquired message from fingerprint vendor library: %d", info);
    return AcquiredInfo::UNKNOWN;
}

bool Session::checkSensorLockout() {
    LockoutTracker::LockoutMode lockoutMode;
    int64_t timeLeft = 0;
    bool shouldStartTimer = false;
    {
        std::lock_guard<std::mutex> lock(mLockoutMutex);
        lockoutMode = mLockoutTracker.getMode();
        if (lockoutMode == LockoutTracker::LockoutMode::kPermanent) {
            mIsLockoutTimerAborted = true;
            mLockoutCv.notify_all();
        } else if (lockoutMode == LockoutTracker::LockoutMode::kTimed) {
            timeLeft = mLockoutTracker.getLockoutTimeLeft();
            shouldStartTimer = !mIsLockoutTimerStarted && timeLeft > 0;
        }
    }

    if (lockoutMode == LockoutTracker::LockoutMode::kPermanent) {
        ALOGE("Fail: lockout permanent");
        if (mCb) {
            mCb->onLockoutPermanent();
        }
        return true;
    }
    if (lockoutMode == LockoutTracker::LockoutMode::kTimed) {
        ALOGE("Fail: lockout timed: %" PRId64, timeLeft);
        if (mCb) {
            mCb->onLockoutTimed(timeLeft);
        }
        if (shouldStartTimer) {
            startLockoutTimer(timeLeft);
        }
        return true;
    }
    return false;
}

void Session::clearLockout(bool clearAttemptCounter, std::optional<uint64_t> timerGen) {
    {
        std::lock_guard<std::mutex> lock(mLockoutMutex);
        if (timerGen.has_value() && *timerGen != mLockoutTimerGeneration) {
            return;
        }
        mLockoutTracker.reset(clearAttemptCounter);
        mIsLockoutTimerAborted = true;
        mLockoutCv.notify_all();
    }
    if (mCb) {
        mCb->onLockoutCleared();
    }
}

void Session::startLockoutTimer(int64_t timeout) {
    if (timeout <= 0 || isClosed()) {
        return;
    }
    std::thread oldThread;
    {
        std::lock_guard<std::mutex> lock(mLockoutMutex);
        if (mIsLockoutTimerStarted) {
            return;
        }
        if (mLockoutTimerThread.joinable()) {
            oldThread = std::move(mLockoutTimerThread);
        }
        const uint64_t gen = ++mLockoutTimerGeneration;
        mIsLockoutTimerStarted = true;
        mIsLockoutTimerAborted = false;
        mLockoutTimerThread = std::thread([this, timeout, gen]() {
            std::unique_lock<std::mutex> lock(mLockoutMutex);
            mLockoutCv.wait_for(lock, std::chrono::milliseconds(timeout), [this, gen]() {
                return mIsLockoutTimerAborted || gen != mLockoutTimerGeneration;
            });
            bool shouldClear = !mIsLockoutTimerAborted && gen == mLockoutTimerGeneration;
            if (gen == mLockoutTimerGeneration) {
                mIsLockoutTimerStarted = false;
                mIsLockoutTimerAborted = false;
            }
            lock.unlock();
            if (shouldClear && !isClosed()) {
                clearLockout(false, gen);
            }
        });
    }
    if (oldThread.joinable()) {
        oldThread.join();
    }
}

void Session::stopLockoutTimer() {
    std::thread timerThread;
    {
        std::lock_guard<std::mutex> lock(mLockoutMutex);
        mIsLockoutTimerAborted = true;
        mLockoutCv.notify_all();
        if (mLockoutTimerThread.joinable() &&
            mLockoutTimerThread.get_id() != std::this_thread::get_id()) {
            timerThread = std::move(mLockoutTimerThread);
        }
    }
    if (timerThread.joinable()) {
        timerThread.join();
    }
}

void Session::notify(const fingerprint_msg_t* msg) {
    if (!msg || isClosed()) {
        return;
    }
    // const uint64_t devId = reinterpret_cast<uint64_t>(mDevice);
    switch (msg->type) {
        case FINGERPRINT_ERROR: {
            mHasActiveOperation = false;
            if (msg->data.error == FINGERPRINT_ERROR_LOCKOUT) {
                ALOGD("onError(LOCKOUT)");
                if (!checkSensorLockout()) {
                    if (mCb) {
                        mCb->onLockoutTimed(LOCKOUT_TIMED_DURATION);
                    }
                    startLockoutTimer(LOCKOUT_TIMED_DURATION);
                }
                break;
            }
            int32_t vendorCode = 0;
            Error result = VendorErrorFilter(msg->data.error, &vendorCode);
            ALOGD("onError(%hhd, %d)", result, vendorCode);
            if (mCb) {
                mCb->onError(result, vendorCode);
            }
        } break;
        case FINGERPRINT_ACQUIRED: {
            int32_t vendorCode = 0;
            AcquiredInfo result =
                    VendorAcquiredFilter(msg->data.acquired.acquired_info, &vendorCode);
            ALOGD("onAcquired(%hhd, %d)", result, vendorCode);
            if (mUdfpsHandler) {
                mUdfpsHandler->onAcquired(static_cast<int32_t>(result), vendorCode);
            }
            // don't process vendor messages further since frameworks try to disable
            // udfps display mode on vendor acquired messages but our sensors send a
            // vendor message during processing...
            if (result != AcquiredInfo::VENDOR && mCb) {
                mCb->onAcquired(result, vendorCode);
            }
        } break;
        case FINGERPRINT_TEMPLATE_ENROLLING: {
            if (msg->data.enroll.samples_remaining == 0) {
                mHasActiveOperation = false;
            }
#ifndef IMPL_V2
            ALOGD("onEnrollResult(fid=%d, gid=%d, rem=%d)", msg->data.enroll.finger.fid,
                  msg->data.enroll.finger.gid, msg->data.enroll.samples_remaining);
#else
            ALOGD("onEnrollResult(fid=%d, rem=%d)", msg->data.enroll.finger.fid,
                  msg->data.enroll.samples_remaining);
#endif
            if (mCb) {
                mCb->onEnrollmentProgress(msg->data.enroll.finger.fid,
                                          msg->data.enroll.samples_remaining);
            }

        } break;
        case FINGERPRINT_TEMPLATE_REMOVED: {
#ifndef IMPL_V2
            ALOGD("onRemove(fid=%d, gid=%d, rem=%d)", msg->data.removed.finger.fid,
                  msg->data.removed.finger.gid, msg->data.removed.remaining_templates);
            if (msg->data.removed.finger.fid != 0) {
                std::vector<int32_t> enrollments = {
                        static_cast<int32_t>(msg->data.removed.finger.fid)};
                if (mCb) {
                    mCb->onEnrollmentsRemoved(enrollments);
                }
            } else if (msg->data.removed.remaining_templates == 0 && mCb) {
                mCb->onEnrollmentsRemoved({});
            }
#else
            std::vector<int32_t> enrollments;
            enrollments.reserve(NUM_FINGERS);
            for (unsigned int i = 0; i < NUM_FINGERS; i++) {
                int32_t fid = msg->data.removed.fingers[i].fid;
                if (!fid) break;
                ALOGD("onRemove(fid=%d)", fid);
                enrollments.push_back(fid);
            }
            if (!enrollments.empty() && mCb) {
                mCb->onEnrollmentsRemoved(enrollments);
            }
#endif
        } break;
        case FINGERPRINT_AUTHENTICATED: {
#ifndef IMPL_V2
            ALOGD("onAuthenticated(fid=%d, gid=%d)", msg->data.authenticated.finger.fid,
                  msg->data.authenticated.finger.gid);
#else
            ALOGD("onAuthenticated(fid=%d)", msg->data.authenticated.finger.fid);
#endif
            if (msg->data.authenticated.finger.fid != 0) {
                mHasActiveOperation = false;
                const hw_auth_token_t hat = msg->data.authenticated.hat;
                HardwareAuthToken authToken;
                translate(hat, authToken);

                {
                    std::lock_guard<std::mutex> lock(mLockoutMutex);
                    mLockoutTracker.reset(true);
                }
                if (mUdfpsHandler) {
                    mUdfpsHandler->onAuthenticationSucceeded();
                }
                if (mCb) {
                    mCb->onAuthenticationSucceeded(msg->data.authenticated.finger.fid, authToken);
                }
            } else {
                {
                    std::lock_guard<std::mutex> lock(mLockoutMutex);
                    mLockoutTracker.addFailedAttempt();
                }
                if (mUdfpsHandler) {
                    mUdfpsHandler->onAuthenticationFailed();
                }
                if (mCb) {
                    mCb->onAuthenticationFailed();
                }
                checkSensorLockout();
            }
        } break;
        case FINGERPRINT_TEMPLATE_ENUMERATING: {
#ifndef IMPL_V2
            ALOGD("onEnumerate(fid=%d, gid=%d, rem=%d)", msg->data.enumerated.finger.fid,
                  msg->data.enumerated.finger.gid, msg->data.enumerated.remaining_templates);
            std::vector<int32_t> enrollments;
            bool done = false;
            {
                std::lock_guard<std::mutex> lock(mEnumeratedMutex);
                mEnumeratedEnrollments.push_back(
                        static_cast<int32_t>(msg->data.enumerated.finger.fid));
                if (msg->data.enumerated.remaining_templates == 0) {
                    enrollments.swap(mEnumeratedEnrollments);
                    done = true;
                }
            }
            if (done && mCb) {
                mCb->onEnrollmentsEnumerated(enrollments);
            }
#else
            std::vector<int32_t> enrollments;
            enrollments.reserve(NUM_FINGERS);
            for (unsigned int i = 0; i < NUM_FINGERS; i++) {
                int32_t fid = msg->data.enumerated.fingers[i].fid;
                if (!fid) break;
                ALOGD("onEnumerate(fid=%d)", fid);
                enrollments.push_back(fid);
            }
            if (mCb) {
                mCb->onEnrollmentsEnumerated(enrollments);
            }
#endif
        } break;
#ifdef IMPL_V2
        case FINGERPRINT_CHALLENGE_GENERATED: {
            ALOGD("onChallengeGenerated(%" PRIu64 ")", msg->data.challenge.value);
            if (mCb) {
                mCb->onChallengeGenerated(msg->data.challenge.value);
            }
        } break;
        case FINGERPRINT_CHALLENGE_REVOKED: {
            ALOGD("onChallengeRevoked(%" PRIu64 ")", msg->data.challenge.value);
            if (mCb) {
                mCb->onChallengeRevoked(msg->data.challenge.value);
            }
        } break;
        case FINGERPRINT_AUTHENTICATOR_ID_RETRIEVED: {
            ALOGD("onAuthenticatorIdRetrieved(%" PRIu64 ")", msg->data.authenticator.id);
            if (mCb) {
                mCb->onAuthenticatorIdRetrieved(msg->data.authenticator.id);
            }
        } break;
        case FINGERPRINT_AUTHENTICATOR_ID_INVALIDATED: {
            ALOGD("onAuthenticatorIdInvalidated(%" PRIu64 ")", msg->data.authenticator.id);
            if (mCb) {
                mCb->onAuthenticatorIdInvalidated(msg->data.authenticator.id);
            }
        } break;
        case FINGERPRINT_RESET_LOCKOUT: {
            ALOGD("onLockoutCleared");
            stopLockoutTimer();
            clearLockout(true);
        } break;
#endif
    }
}

}  // namespace aidl::android::hardware::biometrics::fingerprint
