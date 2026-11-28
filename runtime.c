#include <stdint.h>

/* This synthetic library reports its identity. It does not perform inference. */
__attribute__((used, section(".safebom.runtime")))
const char fixture_runtime_descriptor[] =
#ifdef FIXTURE_INT8
    "{\"name\":\"fixture-runtime\",\"version\":\"2.1.0\"}";
#else
    "{\"name\":\"fixture-runtime\",\"version\":\"1.0.0\"}";
#endif

unsigned int fixture_runtime_version(void)
{
    return (unsigned int)fixture_runtime_descriptor[0];
}
