# Example output

Real results from two public OpenWrt images for the TP-Link Archer C7 v2, made with pqscan 0.17.2. The images come from [downloads.openwrt.org](https://downloads.openwrt.org/releases/); the commands to fetch them are in [docs/tested-on.md](../docs/tested-on.md#firmware-samples).

**One image: OpenWrt 25.12.5**

```
pqscan openwrt-25.12.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin \
    --html openwrt-25.12.5-archer-c7.html --pdf openwrt-25.12.5-archer-c7.pdf --cbom openwrt-25.12.5-archer-c7.cdx.json
```

| File | What it is |
|---|---|
| [`openwrt-25.12.5-archer-c7.txt`](openwrt-25.12.5-archer-c7.txt) | what the terminal shows |
| [`openwrt-25.12.5-archer-c7.pdf`](openwrt-25.12.5-archer-c7.pdf) | the report on A4 |
| [`openwrt-25.12.5-archer-c7.html`](openwrt-25.12.5-archer-c7.html) | the same report as one self-contained page (download it and open it in a browser) |
| [`openwrt-25.12.5-archer-c7.cdx.json`](openwrt-25.12.5-archer-c7.cdx.json) | the inventory as a CycloneDX 1.6 CBOM |

**Two releases compared: OpenWrt 23.05.5 → 25.12.5**

```
pqscan diff openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin \
            openwrt-25.12.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin \
    --html diff-23.05.5-to-25.12.5.html --pdf diff-23.05.5-to-25.12.5.pdf
```

| File | What it is |
|---|---|
| [`diff-23.05.5-to-25.12.5.txt`](diff-23.05.5-to-25.12.5.txt) | what the terminal shows |
| [`diff-23.05.5-to-25.12.5.pdf`](diff-23.05.5-to-25.12.5.pdf) | the comparison report on A4 |
| [`diff-23.05.5-to-25.12.5.html`](diff-23.05.5-to-25.12.5.html) | the same report as one page |

[← Back to the README](../README.md)
