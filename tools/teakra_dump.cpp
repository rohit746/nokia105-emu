// Every instruction as teakra, another disassembler of the Teak family, writes it, for
// tools/teakra_check.py. teakra (MIT licence, https://github.com/wwylele/teakra) isn't part of
// this repository: get it outside of it and build this against it:
//   c++ -std=c++17 -I TEAKRA/include tools/teakra_dump.cpp TEAKRA/src/disassembler.cpp -o OUT/teakra_dump
//   OUT/teakra_dump > OUT/all.txt              each first word, with 0x1234 behind it
//   OUT/teakra_dump IMAGE.bin > OUT/image.txt  each word of an image, with the one behind it
// A line has the place, the number of words and teakra's text, its parts between bars. The second
// file is a listing of the firmware's: keep it out of git.
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>
#include "teakra/disassembler.h"

static void line(std::size_t at, std::uint16_t word, std::uint16_t next) {
    std::string text;
    for (const auto& part : Teakra::Disassembler::GetTokenList(word, next))
        text += (text.empty() ? "" : "|") + part;
    std::printf("%zx\t%d\t%s\n", at, Teakra::Disassembler::NeedExpansion(word) ? 2 : 1, text.c_str());
}

int main(int argc, char** argv) {
    if (argc < 2) {
        for (unsigned word = 0; word < 0x10000; ++word)
            line(word, static_cast<std::uint16_t>(word), 0x1234);
        return 0;
    }
    std::ifstream file(argv[1], std::ios::binary);
    if (!file) {
        std::fprintf(stderr, "%s can't be read\n", argv[1]);
        return 1;
    }
    std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(file)), {});
    bytes.resize(bytes.size() / 2 * 2 + 2);
    auto word = [&](std::size_t at) { return static_cast<std::uint16_t>(bytes[2 * at] | bytes[2 * at + 1] << 8); };
    for (std::size_t at = 0; at + 1 < bytes.size() / 2; ++at)
        line(at, word(at), word(at + 1));
}
