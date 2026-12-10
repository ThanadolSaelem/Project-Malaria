"use client";

import * as React from "react";

import { CopyIcon, EyeIcon, EyeOffIcon, KeyRoundIcon, Loader2Icon, PlusIcon, RefreshCwIcon, SaveIcon, TrashIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { TaskCredential } from "@/lib/types";

// Credentials tab (#3): the task's test accounts — user-declared (program alias
// accounts) and agent-recorded (accounts the workers registered themselves).
// Passwords render masked; reveal and copy are explicit.
export function CredentialsTab({ taskId }: { taskId: string }) {
  const [items, setItems] = React.useState<TaskCredential[] | null>(null);
  const [error, setError] = React.useState("");
  const [revealed, setRevealed] = React.useState<Set<number>>(new Set());
  const [domain, setDomain] = React.useState("");
  const [username, setUsername] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [note, setNote] = React.useState("");
  const [adding, setAdding] = React.useState(false);

  // Target Auth YAML (Bearer / Login + RFC 6238 TOTP)
  const [authYaml, setAuthYaml] = React.useState("");
  const [authConfigured, setAuthConfigured] = React.useState(false);
  const [authMode, setAuthMode] = React.useState("");
  const [authDomain, setAuthDomain] = React.useState("");
  const [authHasTotp, setAuthHasTotp] = React.useState(false);
  const [totpCode, setTotpCode] = React.useState("");
  const [totpRemaining, setTotpRemaining] = React.useState(0);
  const [authTemplates, setAuthTemplates] = React.useState<{ bearer: string; login_totp: string } | null>(null);
  const [savingAuth, setSavingAuth] = React.useState(false);

  const loadAuthYaml = React.useCallback(async () => {
    try {
      const res = await api.getTaskAuthYaml(taskId);
      setAuthConfigured(res.configured);
      if (res.yaml) setAuthYaml(res.yaml);
      setAuthMode(res.parsed?.mode ?? "");
      setAuthDomain(res.parsed?.domain ?? "");
      setAuthHasTotp(Boolean(res.parsed?.has_totp));
      if (res.templates) setAuthTemplates(res.templates);
      if (res.totp?.ok && res.totp.code) {
        setTotpCode(res.totp.code);
        setTotpRemaining(res.totp.remaining_seconds ?? 30);
      } else {
        setTotpCode("");
        setTotpRemaining(0);
      }
    } catch {
      // Non-fatal if control plane is restarting
    }
  }, [taskId]);

  const refreshTotp = React.useCallback(async () => {
    try {
      const res = await api.generateTaskTotp(taskId);
      if (res.ok && res.code) {
        setTotpCode(res.code);
        setTotpRemaining(res.remaining_seconds ?? 30);
      }
    } catch {
      // ignore
    }
  }, [taskId]);

  React.useEffect(() => {
    void loadAuthYaml();
  }, [loadAuthYaml]);

  React.useEffect(() => {
    if (!authHasTotp) return;
    const t = setInterval(() => {
      setTotpRemaining((prev) => {
        if (prev <= 1) {
          void refreshTotp();
          return 30;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(t);
  }, [authHasTotp, refreshTotp]);

  async function saveAuthYaml() {
    setSavingAuth(true);
    try {
      const res = await api.saveTaskAuthYaml(taskId, authYaml);
      setAuthConfigured(Boolean(res.configured));
      setAuthMode(res.parsed?.mode ?? "");
      setAuthDomain(res.parsed?.domain ?? "");
      setAuthHasTotp(Boolean(res.parsed?.has_totp));
      if (res.totp?.ok && res.totp.code) {
        setTotpCode(res.totp.code);
        setTotpRemaining(res.totp.remaining_seconds ?? 30);
      } else {
        setTotpCode("");
        setTotpRemaining(0);
      }
      toast.success(res.configured ? "บันทึก Target Auth YAML เรียบร้อย" : "ล้าง Target Auth YAML แล้ว");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSavingAuth(false);
    }
  }

  const load = React.useCallback(() => {
    api
      .taskCredentials(taskId)
      .then((r) => {
        setItems(r);
        setError("");
      })
      .catch((e) => setError((e as Error).message));
  }, [taskId]);

  React.useEffect(() => {
    load();
    // Agent runs can record credentials mid-task; a light poll keeps the tab current.
    const timer = setInterval(load, 15000);
    return () => clearInterval(timer);
  }, [load]);

  async function add() {
    if (!domain.trim() || !username.trim()) return;
    setAdding(true);
    try {
      await api.addTaskCredential(taskId, {
        domain: domain.trim(),
        username: username.trim(),
        password, // empty = "agent generates and records it"
        note: note.trim(),
      });
      setDomain("");
      setUsername("");
      setPassword("");
      setNote("");
      load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setAdding(false);
    }
  }

  async function remove(id: number) {
    try {
      await api.deleteTaskCredential(taskId, id);
      load();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  function toggle(id: number) {
    setRevealed((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle>Test accounts</CardTitle>
          <CardDescription>
            Test accounts for this task. Entries with an empty password mean the agent registers that account and records it. Agent-recorded accounts appear here automatically.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {error ? <p className="text-destructive text-sm">{error}</p> : null}
          {items === null ? (
            <Skeleton className="h-24 w-full" />
          ) : items.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>No test accounts</EmptyTitle>
                <EmptyDescription>
                  Add one below, or declare them when creating the task — the agent reuses them for authenticated testing.
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <div className="flex flex-col divide-y">
              {items.map((c) => (
                <div key={c.id} className="flex flex-wrap items-center gap-2 py-2.5">
                  <code className="text-sm font-medium">{c.domain}</code>
                  <span className="text-muted-foreground text-sm">{c.username}</span>
                  <Badge variant={c.source === "agent" ? "secondary" : "outline"}>
                    {c.source === "agent" ? "agent-recorded" : "declared"}
                  </Badge>
                  <div className="ml-auto flex items-center gap-1">
                    <code className="max-w-40 truncate rounded bg-muted px-2 py-0.5 text-sm">
                      {c.password === "" ? "— agent generates —" : revealed.has(c.id) ? c.password : "•".repeat(Math.min(c.password.length, 12))}
                    </code>
                    {c.password !== "" ? (
                      <>
                        <Button size="icon" variant="ghost" className="size-7" aria-label={revealed.has(c.id) ? "Hide password" : "Reveal password"} onClick={() => toggle(c.id)}>
                          {revealed.has(c.id) ? <EyeOffIcon /> : <EyeIcon />}
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="size-7"
                          aria-label="Copy password"
                          onClick={() => navigator.clipboard?.writeText(c.password).catch(() => {})}
                        >
                          <CopyIcon />
                        </Button>
                      </>
                    ) : null}
                    <Button size="icon" variant="ghost" className="size-7" aria-label="Delete credential" onClick={() => remove(c.id)}>
                      <TrashIcon />
                    </Button>
                  </div>
                  {c.note ? <p className="text-muted-foreground w-full text-xs">{c.note}</p> : null}
                </div>
              ))}
            </div>
          )}
          <div className="grid gap-2 sm:grid-cols-[1fr_1fr_1fr_auto]">
            <Input placeholder="domain (e.g. target.example.com)" value={domain} onChange={(e) => setDomain(e.target.value)} />
            <Input placeholder="email or username" value={username} onChange={(e) => setUsername(e.target.value)} />
            <Input
              placeholder="password (empty = agent generates)"
              type="text"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <Button variant="outline" disabled={adding || !domain.trim() || !username.trim()} onClick={add}>
              <PlusIcon /> Add
            </Button>
            <Input className="sm:col-span-4" placeholder="note (optional, e.g. program alias account)" value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyRoundIcon className="size-4" /> Target Auth YAML (Bearer / Login + TOTP 2FA)
            </CardTitle>
            <CardDescription>
              กำหนด Bearer Token, Custom Headers หรือฟอร์ม Login พร้อม RFC 6238 TOTP Secret สำหรับ Authenticated Scan (เก็บ Local-First และเปิดให้ Agent เรียกผ่าน MCP <code>get_task_auth_context</code>)
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {authConfigured ? (
              <Badge variant="default" className="font-mono text-xs">
                ACTIVE · {authMode || "custom"}{authDomain ? ` · ${authDomain}` : ""}
              </Badge>
            ) : (
              <Badge variant="outline" className="font-mono text-xs">NOT CONFIGURED</Badge>
            )}
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {authHasTotp && totpCode ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-muted/40 px-3 py-2.5">
              <div className="flex items-center gap-3">
                <span className="text-xs font-medium text-muted-foreground">Live TOTP 2FA:</span>
                <code className="rounded bg-background px-2.5 py-1 font-mono text-lg font-bold tracking-widest">
                  {totpCode}
                </code>
                <Badge variant="secondary" className="font-mono text-xs">
                  {totpRemaining}s
                </Badge>
              </div>
              <div className="flex items-center gap-1.5">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    navigator.clipboard?.writeText(totpCode).catch(() => {});
                    toast.success("คัดลอกรหัส TOTP แล้ว");
                  }}
                >
                  <CopyIcon className="size-3.5" /> Copy
                </Button>
                <Button size="sm" variant="ghost" onClick={() => void refreshTotp()}>
                  <RefreshCwIcon className="size-3.5" />
                </Button>
              </div>
            </div>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() =>
                setAuthYaml(
                  authTemplates?.bearer ??
                    `mode: bearer\ndomain: target.example.com\nheader_name: Authorization\nbearer_token: "REPLACE_WITH_TEST_TOKEN"\nheaders:\n  X-Tenant-ID: "staging"\nnotes: "Authorized test account"\n`,
                )
              }
            >
              Bearer Template
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() =>
                setAuthYaml(
                  authTemplates?.login_totp ??
                    `mode: login\ndomain: target.example.com\nlogin_url: https://target.example.com/login\nusername: "auditor@example.com"\npassword: "REPLACE_TEST_PASSWORD"\nusername_field: "email"\npassword_field: "password"\ntotp_secret: "JBSWY3DPEHPK3PXP"\ntotp_field: "otp_code"\nsuccess_indicator: "/dashboard"\nnotes: "Authorized QA account with 2FA"\n`,
                )
              }
            >
              Login + TOTP Template
            </Button>
            <div className="ml-auto flex items-center gap-2">
              {authConfigured ? (
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  disabled={savingAuth}
                  onClick={async () => {
                    setSavingAuth(true);
                    try {
                      await api.deleteTaskAuthYaml(taskId);
                      setAuthYaml("");
                      setAuthConfigured(false);
                      setAuthHasTotp(false);
                      setTotpCode("");
                      toast.success("ลบ Target Auth YAML แล้ว");
                    } catch (e) {
                      toast.error((e as Error).message);
                    } finally {
                      setSavingAuth(false);
                    }
                  }}
                >
                  <TrashIcon className="size-3.5" /> Remove
                </Button>
              ) : null}
              <Button type="button" size="sm" disabled={savingAuth} onClick={() => void saveAuthYaml()}>
                {savingAuth ? <Loader2Icon className="size-3.5 animate-spin" /> : <SaveIcon className="size-3.5" />}
                Save Auth YAML
              </Button>
            </div>
          </div>

          <Textarea
            rows={9}
            className="font-mono text-xs"
            placeholder="mode: bearer | login&#10;domain: target.example.com&#10;bearer_token: ...&#10;totp_secret: ..."
            value={authYaml}
            onChange={(e) => setAuthYaml(e.target.value)}
          />
        </CardContent>
      </Card>
    </div>
  );
}
