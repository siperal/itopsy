#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Siperal Bilisim LTD
# Additional terms under AGPL section 7(b) apply: see NOTICE.
npm run build
mkdir -p out
cp -r public .next/standalone/public
cp -r .next/static .next/standalone/.next/static
cd .next/standalone
zip -r itopsy-demo.zip .
mv ./itopsy-demo.zip ../../out/
cd ..
cd ..
