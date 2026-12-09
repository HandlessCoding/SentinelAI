/* Harmless fixture: read the current process ID and return. */
#include <windows.h>

int fixture_entry(void) {
    return GetCurrentProcessId() == 0;
}
