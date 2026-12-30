// What teakra's interpreter does with the cases of tools/teak_effects.py, which builds this file against
// a copy of teakra's headers (MIT licence, https://github.com/wwylele/teakra; not in this repository).
// A line of the input has the number of steps, 0 for as many as it takes to reach STOP, the words of the
// instructions between commas, and the state before, a number for each of FIELDS. A line of the output
// has the state after, where it goes on and each word written, or "undefined".
#include <cstdint>
#include <cstdio>
#include <functional>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include "interpreter.h"
#include "shared_memory.h"

using namespace Teakra;
constexpr u16 START = 0x1000, STOP = 0x1080;

// the memory holds a number made from the address until it is written
std::map<u16, u16> program, written, code_written;
static u16 filled(unsigned address, unsigned salt) {
    return static_cast<u16>((address + salt) * 0x9e3b ^ address >> 5);
}
MemoryInterface::MemoryInterface(SharedMemory& s, MemoryInterfaceUnit& u) : shared_memory(s), memory_interface_unit(u) {}
u16 MemoryInterface::ProgramRead(u32 address) const {
    u16 at = static_cast<u16>(address);
    if (auto found = code_written.find(at); found != code_written.end())
        return found->second;
    auto found = program.find(at);
    return found != program.end() ? found->second : at >= START && at <= STOP ? 0 : filled(at, 7);
}
void MemoryInterface::ProgramWrite(u32 address, u16 value) { code_written[static_cast<u16>(address)] = value; }
u16 MemoryInterface::DataRead(u16 address, bool) {
    auto found = written.find(address);
    return found != written.end() ? found->second : filled(address, 0);
}
void MemoryInterface::DataWrite(u16 address, u16 value, bool) { written[address] = value; }

struct Field {
    std::string name;
    std::function<u64(RegisterState&)> get;
    std::function<void(RegisterState&, u64)> set;
};
#define WORD(NAME, PLACE) {NAME, [](RegisterState& r) -> u64 { return r.PLACE; }, [](RegisterState& r, u64 v) { r.PLACE = static_cast<u16>(v); }}
#define WIDE(NAME, PLACE) {NAME, [](RegisterState& r) -> u64 { return r.PLACE & 0xff'ffff'ffff; }, [](RegisterState& r, u64 v) { r.PLACE = SignExtend<40>(v); }}
const std::vector<Field> FIELDS = {
    WIDE("a0", a[0]), WIDE("a1", a[1]), WIDE("b0", b[0]), WIDE("b1", b[1]),
    {"p0", [](RegisterState& r) -> u64 { return SignExtend<33, u64>(r.p[0] | static_cast<u64>(r.pe[0]) << 32) & 0xff'ffff'ffff; },
     [](RegisterState& r, u64 v) { r.p[0] = static_cast<u32>(v); r.pe[0] = v >> 32 & 1; }},
    WORD("r0", r[0]), WORD("r1", r[1]), WORD("r2", r[2]), WORD("r3", r[3]), WORD("r4", r[4]), WORD("r5", r[5]), WORD("r7", r[7]),
    WORD("x0", x[0]), WORD("y0", y[0]), WORD("sp", sp), WORD("sv", sv), WORD("repc", repc), WORD("mixp", mixp),
    {"lc", [](RegisterState& r) -> u64 { return r.Lc(); }, [](RegisterState& r, u64 v) { r.Lc() = static_cast<u16>(v); }},
    {"cfgi", [](RegisterState& r) -> u64 { return r.Get<cfgi>(); }, [](RegisterState& r, u64 v) { r.Set<cfgi>(static_cast<u16>(v)); }},
    {"cfgj", [](RegisterState& r) -> u64 { return r.Get<cfgj>(); }, [](RegisterState& r, u64 v) { r.Set<cfgj>(static_cast<u16>(v)); }},
    {"cfgib", [](RegisterState& r) -> u64 { return r.stepib | r.modib << 7; },
     [](RegisterState& r, u64 v) { r.stepib = v & 0x7f; r.modib = static_cast<u16>(v >> 7); }},
    WORD("r0b", r0b), WORD("r1b", r1b), WORD("r4b", r4b),
    WORD("ext0", ext[0]), WORD("ext1", ext[1]), WORD("ext2", ext[2]), WORD("ext3", ext[3]),
    WORD("zf", fz), WORD("mf", fm), WORD("nf", fn), WORD("vf", fv), WORD("cf", fc0), WORD("ef", fe), WORD("rf", fr),
    {"lf", [](RegisterState& r) -> u64 { return r.flm | r.fvl; }, [](RegisterState& r, u64 v) { r.flm = r.fvl = static_cast<u16>(v); }},
    WORD("sat", sat), WORD("ie", ie), WORD("im0", im[0]), WORD("im1", im[1]), WORD("im2", im[2]), WORD("ps", ps[0]),
    WORD("page", page), WORD("s", s), WORD("md0", m[0]), WORD("md1", m[1]), WORD("md2", m[2]), WORD("md3", m[3]),
    WORD("md4", m[4]), WORD("md5", m[5]), WORD("ou0", ou[0]), WORD("ou1", ou[1]), WORD("iu0", iu[0]), WORD("iu1", iu[1]),
    WORD("ip0", ip[0]), WORD("ip1", ip[1]), WORD("ip2", ip[2]), WORD("nmic", nimc), WORD("ic0", ic[0]), WORD("ic1", ic[1]),
    WORD("ic2", ic[2]), WORD("bcn", bcn),
};

int main() {
    std::string line;
    std::getline(std::cin, line);
    std::istringstream head(line);
    std::vector<const Field*> order;
    for (std::string name; head >> name;) {
        const Field* found = nullptr;
        for (const auto& field : FIELDS)
            if (field.name == name)
                found = &field;
        if (!found) {
            std::fprintf(stderr, "no field %s\n", name.c_str());
            return 1;
        }
        order.push_back(found);
    }
    RegisterState regs;
    CoreTiming timing;
    MemoryInterfaceUnit unit;
    SharedMemory shared;
    MemoryInterface memory(shared, unit);
    Interpreter interpreter(timing, regs, memory);
    while (std::getline(std::cin, line)) {
        std::istringstream in(line);
        unsigned steps = 0;
        std::string words;
        in >> steps >> words >> std::hex;
        program.clear(), written.clear(), code_written.clear();
        std::istringstream each(words);
        u16 at = START;
        for (std::string word; std::getline(each, word, ',');)
            program[at++] = static_cast<u16>(std::stoul(word, nullptr, 16));
        regs = RegisterState();
        for (const Field* field : order) {
            u64 value = 0;
            in >> value;
            field->set(regs, value);
        }
        regs.pc = START;
        try {
            for (unsigned done = 0; steps ? done < steps : regs.pc != STOP; ++done) {
                interpreter.Run(1);
                if (done > 5000 || regs.pc == 6 || regs.pc == 0xe || regs.pc == 0x16)
                    throw std::runtime_error("no end, or an interrupt, which isn't tested here");
            }
        } catch (const std::exception&) {
            std::puts("undefined");
            continue;
        }
        for (const Field* field : order)
            std::printf("%llx ", static_cast<unsigned long long>(field->get(regs)));
        std::printf("%x", regs.pc);
        for (auto [address, value] : written)
            std::printf(" d%x=%x", address, value);
        for (auto [address, value] : code_written)
            std::printf(" c%x=%x", address, value);
        std::puts("");
    }
}
