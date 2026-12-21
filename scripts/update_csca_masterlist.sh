#!/bin/bash
set -euo pipefail

# Helper script to fetch or install an official CSCA Master List (.ml, .mls, .ldif, .pem, .der)
# into PassportReaderDemo/CSCA/ so CSCACertificateStore loads all country root certificates automatically.
#
# Official sources:
#   - Netherlands NPKD (CC BY 4.0, direct download allowed <= 1x/day):
#       https://www.npkd.nl/files/ml/NL_MASTERLIST.mls
#   - ICAO PKD Master List Portal: https://pkddownload.icao.int/
#   - Germany BSI CSCA Master List: https://www.bsi.bund.de/EN/Themen/Oeffentliche-Verwaltung/E-Government-Gesetze-und-Umsetzung/Kryptografie-vorgaben/CSCA/csca_node.html

DEST_DIR="PassportReaderDemo/CSCA"
mkdir -p "$DEST_DIR"

if [ $# -eq 0 ] || [ "${1:-}" = "--fetch-nl" ]; then
    echo "Downloading official Dutch CSCA Master List from npkd.nl (CC BY 4.0)..."
    curl -fsSL -o "$DEST_DIR/NL_MASTERLIST.mls" "https://www.npkd.nl/files/ml/NL_MASTERLIST.mls"
    SHA256="$(shasum -a 256 "$DEST_DIR/NL_MASTERLIST.mls" | awk '{print $1}')"
    TODAY="$(date -u +%Y-%m-%d)"
    echo "Downloaded $DEST_DIR/NL_MASTERLIST.mls"
    echo "SHA-256: $SHA256"
    echo "Retrieved: $TODAY (remember to update $DEST_DIR/ATTRIBUTION.md if checksum changed)"
    exit 0
fi

SRC="$1"
if [ ! -f "$SRC" ]; then
    echo "Error: file not found: $SRC"
    exit 1
fi

BASENAME="$(basename "$SRC")"
cp "$SRC" "$DEST_DIR/$BASENAME"
echo "Installed $DEST_DIR/$BASENAME"
echo "Make sure $DEST_DIR/$BASENAME is added to your Xcode app target's Copy Bundle Resources phase."
