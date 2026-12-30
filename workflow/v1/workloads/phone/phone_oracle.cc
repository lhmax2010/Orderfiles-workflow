#include <cstdio>
#include <string>
#include <phonenumbers/phonenumber.pb.h>
#include <phonenumbers/phonenumberutil.h>
#include "throw_logger.h"

using i18n::phonenumbers::NullLogger;
using i18n::phonenumbers::PhoneNumber;
using i18n::phonenumbers::PhoneNumberUtil;

int main(int argc, char** argv)
{
    if (argc != 2)
        return 1;

    const std::string scenario(argv[1]);
    PhoneNumberUtil& util = *PhoneNumberUtil::GetInstance();

    if (scenario == "cross-dso-eh") {
        int observed = 0;
        util.SetLogger(phone_throw_logger());
        try {
            util.GetCountryCodeForRegion("ZZ");
        } catch (const PhoneFixtureError& error) {
            observed = error.code();
        } catch (...) {
            return 2;
        }
        util.SetLogger(new NullLogger);
        if (observed != 81)
            return 3;
        std::puts("PHONE_OK cross-dso-eh 81");
        return 0;
    }

    if (scenario == "cross-dso-no-throw") {
        util.SetLogger(new NullLogger);
        if (util.GetCountryCodeForRegion("ZZ") != 0)
            return 9;
        std::puts("PHONE_OK cross-dso-no-throw");
        return 0;
    }

    PhoneNumber number;
    if (scenario == "held-out-ch") {
        std::string output;
        if (util.Parse("044 668 18 00", "CH", &number) != PhoneNumberUtil::NO_PARSING_ERROR ||
            !util.IsValidNumber(number))
            return 10;
        util.Format(number, PhoneNumberUtil::E164, &output);
        if (output != "+41446681800")
            return 11;
        std::puts("PHONE_OK held-out-ch +41446681800");
        return 0;
    }

    if (scenario == "reject-text") {
        if (util.Parse("not a phone number", "US", &number) != PhoneNumberUtil::NOT_A_NUMBER)
            return 4;
        std::puts("PHONE_OK reject-text");
        return 0;
    }
    if (scenario != "parse-us" && scenario != "format-global")
        return 5;
    const bool us = scenario == "parse-us";
    const char* input = us ? "6502530000" : "+442087654321";
    if (util.Parse(input, us ? "US" : "GB", &number) != PhoneNumberUtil::NO_PARSING_ERROR)
        return 6;
    if (!util.IsValidNumber(number))
        return 7;
    std::string formatted;
    util.Format(number, PhoneNumberUtil::E164, &formatted);
    if (formatted != (us ? "+16502530000" : "+442087654321"))
        return 8;
    std::printf("PHONE_OK %s %s\n", scenario.c_str(), formatted.c_str());
}
