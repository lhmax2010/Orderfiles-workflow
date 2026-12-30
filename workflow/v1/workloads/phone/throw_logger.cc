#include "throw_logger.h"

PhoneFixtureError::~PhoneFixtureError() noexcept = default;

namespace {
class ThrowOnLevel final : public i18n::phonenumbers::Logger {
public:
    ThrowOnLevel() { set_level(i18n::phonenumbers::LOG_WARNING); }
    void WriteLevel() override { throw PhoneFixtureError(81); }
    void WriteMessage(const std::string&) noexcept override {}
};
}

extern "C" i18n::phonenumbers::Logger* phone_throw_logger()
{
    return new ThrowOnLevel;
}
