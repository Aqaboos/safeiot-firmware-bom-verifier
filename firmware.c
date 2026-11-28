#include <stdint.h>

extern unsigned int fixture_runtime_version(void);
extern const uint8_t fixture_model[];
extern const uint8_t fixture_certificate[];
extern const uint8_t fixture_signature[];

/* Load linked assets so their inclusion is observable in the compiled ELF. */
volatile unsigned int observed_assets;

void _start(void)
{
    observed_assets = fixture_runtime_version()
        ^ fixture_model[0] ^ fixture_certificate[0] ^ fixture_signature[0];
    for (;;) {
    }
}
