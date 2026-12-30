#ifndef ORDERFILE_PHONE_THROW_LOGGER_H
#define ORDERFILE_PHONE_THROW_LOGGER_H

#include <exception>
#include <phonenumbers/logger.h>

class PhoneFixtureError final : public std::exception {
public:
    explicit PhoneFixtureError(int code) : code_(code) {}
    ~PhoneFixtureError() noexcept override;
    int code() const noexcept { return code_; }

private:
    int code_;
};

extern "C" i18n::phonenumbers::Logger* phone_throw_logger();

#endif
