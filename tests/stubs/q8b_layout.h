/* Stand-in for the one value the DMA test reads from the parent project's UEFI loader header
 * (malum-xlate/q8b/q8b_layout.h): the memory below 4 GiB that the loader reserves for the card. */
#pragma once

#define MQ8B_WIFI_DMA_BYTES 0x40000ULL
