// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
"use client";

import { ExclamationCircleIcon } from "@heroicons/react/24/outline";

interface ErrorProps {
  message: string;
}

export default function ErrorGeneric({ message }: ErrorProps) {
  return (
    <div className="flex flex-row flex-nowrap items-center justify-center gap-2 border border-red-100">
      <ExclamationCircleIcon className="size-6 text-red-600" />
      <span className="text-sm tracking-tight">{message}</span>
    </div>
  );
}
