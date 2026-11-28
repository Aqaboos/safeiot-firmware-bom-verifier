SECTION_PROLOGUE(.safebom.model,,)
{
    KEEP(*(.safebom.model.input))
} GROUP_LINK_IN(ROMABLE_REGION)
SECTION_PROLOGUE(.safebom.cert,,)
{
    KEEP(*(.safebom.cert.input))
} GROUP_LINK_IN(ROMABLE_REGION)
SECTION_PROLOGUE(.safebom.signature,,)
{
    KEEP(*(.safebom.signature.input))
} GROUP_LINK_IN(ROMABLE_REGION)
SECTION_PROLOGUE(.safebom.runtime,,)
{
    KEEP(*(.safebom.runtime))
} GROUP_LINK_IN(ROMABLE_REGION)
