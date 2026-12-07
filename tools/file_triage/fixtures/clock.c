/* Harmless fixture: read the Windows tick count and return. */
#include <windows.h>
int main(void) {
    return GetTickCount() == 0;
}
