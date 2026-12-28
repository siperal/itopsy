#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Siperal Bilisim LTD
npm run build
mkdir -p out
cp -r public .next/standalone/public
cp -r .next/static .next/standalone/.next/static
cd .next/standalone
zip -r itopsy-demo.zip .
mv ./itopsy-demo.zip ../../out/
cd ..
cd ..
