#include <stdint.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

extern const uint8_t model_start[];
extern const uint8_t certificate_start[];
extern const uint8_t signature_start[];

extern unsigned int fixture_runtime_version(void);

int main(void)
{
    printk("SafeIoT Zephyr evidence fixture: %02x %02x %02x %02x\n",
           model_start[0], certificate_start[0], signature_start[0], fixture_runtime_version());
    return 0;
}
