// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { ItopsyNode } from "@/lib/itopsy";
import { DeviceNode } from "@/lib/nodes/device";
import { signInAgain } from "@/lib/useMe";
import {
  createContext,
  Dispatch,
  ReactNode,
  SetStateAction,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";

export interface AppStatus {
  source: "mock" | "memgraph";
  graph: { ok: boolean; detail: string };
  hub: { ok: boolean; detail: string };
  ai: { ok: boolean; detail: string; code?: "not_running"; api?: "ollama" | "openai" };
}

interface ItopsyData {
  /** Device whose applications / licenses are inspected. */
  device: DeviceNode | null;
  setDevice: Dispatch<SetStateAction<DeviceNode | null>>;

  isSidebarOpen: boolean;
  setIsSidebarOpen: Dispatch<SetStateAction<boolean>>;

  isAiPanelOpen: boolean;
  setIsAiPanelOpen: Dispatch<SetStateAction<boolean>>;
  /** Opens the assistant with a question (and optionally a node as context). */
  askAi: (question: string, node?: ItopsyNode | null) => void;
  aiRequest: { question: string; node: ItopsyNode | null; at: number } | null;

  /** Backend health: data source, graph db, hub, model. */
  status: AppStatus | null;
}

const ItopsyDataContext = createContext<ItopsyData | undefined>(undefined);

const DEVICE_KEY = "itopsy_device";

export function ItopsyDataProvider({ children }: { children: ReactNode }) {
  const [device, setDevice] = useState<DeviceNode | null>(null);
  const [isSidebarOpen, setIsSidebarOpen] = useState<boolean>(true);
  const [isAiPanelOpen, setIsAiPanelOpen] = useState<boolean>(false);
  const [aiRequest, setAiRequest] = useState<ItopsyData["aiRequest"]>(null);
  const [status, setStatus] = useState<AppStatus | null>(null);

  // Restore / persist the picked device.
  useEffect(() => {
    try {
      const raw = localStorage.getItem(DEVICE_KEY);
      // eslint-disable-next-line react-hooks/set-state-in-effect
      if (raw) setDevice(JSON.parse(raw) as DeviceNode);
    } catch {}
  }, []);
  useEffect(() => {
    if (device) localStorage.setItem(DEVICE_KEY, JSON.stringify(device));
    else localStorage.removeItem(DEVICE_KEY);
  }, [device]);

  useEffect(() => {
    let alive = true;
    const load = () =>
      fetch("/api/status", { cache: "no-store" })
        .then((r) => {
          if (r.status === 401) signInAgain(); // session ended
          if (!r.ok) throw new Error(String(r.status));
          return r.json();
        })
        .then((s: AppStatus) => alive && setStatus(s))
        .catch(() => {});
    load();
    const t = setInterval(load, 30_000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  const askAi = useCallback((question: string, node: ItopsyNode | null = null) => {
    setAiRequest({ question, node, at: Date.now() });
    setIsAiPanelOpen(true);
  }, []);

  return (
    <ItopsyDataContext.Provider
      value={{
        device,
        setDevice,
        isSidebarOpen,
        setIsSidebarOpen,
        isAiPanelOpen,
        setIsAiPanelOpen,
        askAi,
        aiRequest,
        status,
      }}
    >
      {children}
    </ItopsyDataContext.Provider>
  );
}

export function useItopsyData() {
  const context = useContext(ItopsyDataContext);
  if (!context) {
    throw new Error("useItopsyData must be used within a ItopsyDataProvider");
  }
  return context;
}
