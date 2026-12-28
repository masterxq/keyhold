// SPDX-License-Identifier: GPL-3.0-or-later
#include "check.h"
#include "code.h"
#include "channel.h"
#include "failures.h"
#include "wire.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <crypt.h>
#include <unistd.h>

#include <cstdlib>
#include <string>

using namespace keyhold;

static const std::string Characters = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

TEST(secret_moves_and_compares)
{
    Secret a(view("abc"));
    Secret b = std::move(a);
    CHECK(a.empty() && b.equals(view("abc")) && !b.equals(view("abd")) && !b.equals(view("ab")));
    b.shrink(2);
    CHECK(b.equals(view("ab")));
    b = b.clone();
    CHECK(b.text() == "ab");
    CHECK(Secret().equals({}));
}

TEST(encryption_is_bound_to_its_context)
{
    const Secret key = Secret::random(32);
    Bytes box = crypto::encrypt(key, view("text"), view("here"));
    CHECK(crypto::decrypt(key, box, view("here"))->text() == "text");
    CHECK(!crypto::decrypt(key, box, view("there")));
    CHECK(!crypto::decrypt(Secret::random(32), box, view("here")));
    box[30] ^= 1;
    CHECK(!crypto::decrypt(key, box, view("here")));
    CHECK(!crypto::decrypt(key, View(box).first(10), view("here")));
}

TEST(locked_pair)
{
    const auto pair = crypto::LockedPair::create(view("1234"));
    REQUIRE(pair && pair->valid());
    const Bytes sealed = crypto::seal(pair->publicKey, view("text"));
    CHECK(!pair->unlock(view("1235")));
    const auto open = pair->unlock(view("1234"));
    REQUIRE(open);
    CHECK(crypto::open(*open, sealed)->text() == "text");
    const auto next = crypto::LockedPair::lock(*open, view("5678"));
    CHECK(!next->unlock(view("1234")));
    CHECK(crypto::open(*next->unlock(view("5678")), sealed)->text() == "text");
    auto damaged = *pair;
    damaged.cost.memoryKiB = 1u << 31;
    CHECK(!damaged.valid() && !damaged.unlock(view("1234")));
}

TEST(code_format_and_reading)
{
    for (int i = 0; i < 200; ++i) {
        const Secret made = code::generate();
        const Secret shown = code::format(made);
        CHECK(shown.size() == 14 && shown.text()[4] == '-');
        std::string typed(shown.text());
        CHECK(code::parse(view(typed))->equals(made));
        for (char &c : typed)
            c = c == '-' ? ' ' : c == '0' ? 'o' : c == '1' ? (i % 2 ? 'l' : 'I') : char(tolower(c));
        CHECK(code::parse(view(typed))->equals(made));
    }
    CHECK(!code::parse(view("")));
    CHECK(!code::parse(view("U000-0000-0000")));
    CHECK(!code::parse(view("0000-0000-0000-0")));
}

TEST(code_finds_every_single_error_and_swap)
{
    for (int round = 0; round < 20; ++round) {
        const std::string good(code::generate().text());
        for (size_t i = 0; i < good.size(); ++i) {
            for (const char c : Characters) {
                std::string bad = good;
                bad[i] = c;
                CHECK(bool(code::parse(view(bad))) == (c == good[i]));
            }
            for (size_t j = i + 1; j < good.size(); ++j) {
                std::string bad = good;
                std::swap(bad[i], bad[j]);
                CHECK(bool(code::parse(view(bad))) == (good[i] == good[j]));
            }
        }
    }
}

TEST(login_hash)
{
    const Secret made = code::generate();
    const std::string hash = code::loginHash(made);
    CHECK(hash.starts_with("$y$"));
    const std::string printed(code::format(made).text());
    CHECK(hash == crypt(printed.c_str(), hash.c_str()));
    CHECK(hash != crypt(std::string(made.text()).c_str(), hash.c_str()));
    CHECK(hash != code::loginHash(made));
}

TEST(failures_keep_their_place_on_the_disk)
{
    char folder[] = "/tmp/failures-XXXXXX";
    REQUIRE(mkdtemp(folder));
    const std::string file = std::string(folder) + "/failures";
    const auto size = [&] {
        struct stat info {};
        return stat(file.c_str(), &info) == 0 ? info.st_size : -1;
    };
    const Secret id = Secret::random(32);
    const Secret other = Secret::random(32);
    off_t full = 0;
    ino_t inode = 0;
    {
        Failures failures(file);
        full = size();
        CHECK(full > 0); // before anybody typed a PIN
        for (int i = 0; i < 5; ++i)
            CHECK(failures.attempt(id));
        CHECK(failures.attempt(other));
        struct stat info {};
        stat(file.c_str(), &info);
        inode = info.st_ino;
    }
    CHECK(Failures(file).wait(id) > 25 && Failures(file).wait(other) == 0);
    // a write that was cut short costs the last change only: the one of "other"
    for (int copy = 0; copy < 2; ++copy) {
        const std::string damaged = file + std::to_string(copy);
        CHECK(replaceFile(damaged, *[&] {
            const Fd fd(open(file.c_str(), O_RDONLY));
            Bytes data(size_t(full), 0);
            CHECK(read(fd.get(), data.data(), data.size()) == full);
            std::fill_n(data.begin() + copy * full / 2 + full / 4, 100, uint8_t('x'));
            return std::make_optional(data);
        }()));
        CHECK(Failures(damaged).wait(id) > 25);
    }
    // goes on from there, always over the same place
    {
        Failures failures(file);
        failures.success(id);
        for (int i = 0; i < 1000; ++i)
            CHECK(failures.attempt(Secret::random(32)));
        failures.success(other); // its first one may have made room or not
        for (int i = 0; i < 5; ++i)
            CHECK(failures.attempt(other));
    }
    CHECK(Failures(file).wait(id) == 0 && Failures(file).wait(other) > 25);
    struct stat info {};
    stat(file.c_str(), &info);
    CHECK(info.st_size == full && info.st_ino == inode);
    for (const char *suffix : {"", "0", "1"})
        unlink((file + suffix).c_str());
    CHECK(rmdir(folder) == 0);
}

TEST(messages)
{
    wire::Message message(wire::Type::Seal, 42);
    message.add(wire::Tag::Pin, view("1234")).add(wire::Tag::Seconds, 70000).add(wire::Tag::Blob, View());
    const Secret data = message.encode();
    const auto back = wire::Message::parse(data);
    REQUIRE(back);
    CHECK(back->is(wire::Type::Seal) && back->id() == 42);
    CHECK(back->find(wire::Tag::Pin)->text() == "1234" && back->number(wire::Tag::Seconds) == 70000u);
    CHECK(back->find(wire::Tag::Blob)->empty() && !back->find(wire::Tag::OldPin) && !back->number(wire::Tag::Blob));
    for (size_t size = 0; size < data.size(); ++size)
        CHECK(!wire::Message::parse(View(data).first(size)));
    // damage never leads outside of the data
    for (size_t at = 0; at < data.size(); ++at) {
        Secret bad = data.clone();
        bad.data()[at] ^= 0xff;
        wire::Message::parse(bad);
    }
}

TEST(waiting_times)
{
    CHECK(Failures::penalty(4) == 0 && Failures::penalty(5) == 30 && Failures::penalty(6) == 0);
    CHECK(Failures::penalty(10) == 30 && Failures::penalty(11) == 30 && Failures::penalty(40) == 60);
    CHECK(Failures::penalty(139) == 30 * 1024 && Failures::penalty(140) == 86400);
    char work[] = "/tmp/keyhold-XXXXXX";
    REQUIRE(mkdtemp(work));
    const std::string file = std::string(work) + "/failures";
    {
        Failures failures(file);
        for (int i = 0; i < 5; ++i)
            CHECK(failures.wait(view("a")) == 0 && failures.attempt(view("a")));
        CHECK(failures.wait(view("a")) > 28 && failures.wait(view("b")) == 0);
    }
    Failures again(file);
    CHECK(again.wait(view("a")) > 28);
    again.setClockOffset(31);
    CHECK(again.wait(view("a")) == 0);
    again.success(view("a"));
    CHECK(Failures(file).wait(view("a")) == 0);
    struct stat info;
    CHECK(stat(file.c_str(), &info) == 0 && (info.st_mode & 0777) == 0600);
    unlink(file.c_str());
    rmdir(work);
}

int main(int argc, char **argv)
{
    if (!initSecrets())
        return 1;
    crypto::setCheapCosts();
    return check::run(argc, argv);
}
