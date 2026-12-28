// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "devices.h"
#include "hwbinder.h"

namespace keyhold::tee
{
/// Keymaster 4.0 or 4.1 (HIDL), as a HAL of the manufacturer that registers at our binder device.
class HidlKeymaster : public Keymaster
{
public:
    explicit HidlKeymaster(const std::string &device);

    /// Why there is none, for the log.
    const std::string &error() const { return m_binder.error(); }

    bool hardware() override;
    KmError importKey(const Import &import, Bytes &keyBlob) override;
    KmError upgradeKey(View keyBlob, Bytes &upgraded) override;
    KmError beginDecrypt(View keyBlob, View nonce, uint64_t &operationHandle) override;
    KmError finish(uint64_t operationHandle, View ciphertext, View authToken, Secret &plain) override;
    void abort(uint64_t operationHandle) override;

private:
    KmError call(uint32_t method, const Parcel &parcel, const std::function<void(const HwBinder::Reply &)> &read = {});

    HwBinder m_binder;
    uint32_t m_checked = 0; ///< the registration that hardware() asked
    bool m_hardware = false;
    bool m_missing = false; ///< was said in the log
};
}
