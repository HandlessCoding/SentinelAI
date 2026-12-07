# Expected static results

These expectations are based on the fixture sources, before any scanner run.

| Fixture | Known source behavior | Expected capa rule | Expected Ghidra external symbol |
| --- | --- | --- | --- |
| `clock.pe.bin` | Reads the Windows tick count and returns | Fixture imports GetTickCount | GetTickCount |
| `process.pe.bin` | Reads its own process ID and returns | Fixture imports GetCurrentProcessId | GetCurrentProcessId |
| `constant.pe.bin` | Returns a constant without calling a Windows API | No match | Neither tracked symbol |

All three are harmless controls, not malware examples. A matched import suggests
the program may use the API. It does not show that the program ran or that a call
occurred. A negative result covers only these two patterns, not file safety.

The existing clock binary stays unchanged. Build the two controls offline with
MinGW GCC 15.1.0 using
`gcc -Os -s -nostdlib -Wl,-e,fixture_entry,--no-insert-timestamp -o process.pe.bin process.c -lkernel32`
and
`gcc -Os -s -nostdlib -Wl,-e,fixture_entry,--no-insert-timestamp -o constant.pe.bin constant.c`.
The reduced entry point avoids unrelated runtime imports and is for static test
input only. Do not execute the binaries. `fixtures.py` pins the accepted bytes.
