"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowDownIcon,
  ArrowUpIcon,
  ArrowUpRightIcon,
  CameraIcon,
  ChevronRightIcon,
  Loader2Icon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { api } from "@/lib/api";
import { useStoredSortPreference } from "@/lib/sort-preference";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

type SkepticalVerdict = Awaited<ReturnType<typeof api.skepticalJudge>>;
type KillChainData = Awaited<ReturnType<typeof api.findingKillChain>>;

type FindingSortField = "time";

const FINDING_SORT_FIELDS: readonly FindingSortField[] = ["time"];
const FINDING_SORT_PREFERENCE_KEY = "artex_task_findings_sort";

function findingLabel(finding: Finding): string {
  if (finding.name?.trim()) return finding.name;
  if (finding.vulnclass?.trim()) return finding.vulnclass;
  return "Uncategorized";
}

const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function Row({
  f,
  contextTaskId,
  onStatus,
  verdict,
  onVerdict,
}: {
  f: Finding;
  contextTaskId: string;
  onStatus: (f: Finding, next: FindingStatus) => void;
  verdict?: SkepticalVerdict;
  onVerdict: (findingKey: string, next: SkepticalVerdict) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [judging, setJudging] = React.useState(false);
  const [killChain, setKillChain] = React.useState<KillChainData | null>(null);
  const [enriching, setEnriching] = React.useState(false);
  const [captureUrl, setCaptureUrl] = React.useState("");
  const [shotB64, setShotB64] = React.useState("");
  const [shotMime, setShotMime] = React.useState("image/png");
  const [shotName, setShotName] = React.useState("");
  const fileRef = React.useRef<HTMLInputElement>(null);

  const fKey = f.finding_id || f.id;

  React.useEffect(() => {
    if (!open || !f.finding_id || killChain !== null) return;
    api
      .findingKillChain(f.finding_id)
      .then((res) => {
        if (res.ok) setKillChain(res);
      })
      .catch(() => {});
  }, [open, f.finding_id, killChain]);

  async function runEnrich() {
    if (!f.finding_id) return;
    setEnriching(true);
    try {
      const res = await api.enrichFindingKillChain(f.finding_id);
      if (res.ok) {
        setKillChain({ ok: true, finding_id: res.finding_id, auto_synthesized: false, steps: res.steps, enrichment: res.enrichment });
        toast.success(`Auto-Enriched Kill Chain (${res.steps.length} steps · CVSS ${res.enrichment?.cvss_score?.toFixed(1) ?? "?"})`);
      }
    } catch (e) {
      toast.error("Enrich failed: " + (e as Error).message);
    } finally {
      setEnriching(false);
    }
  }

  async function runJudge() {
    setJudging(true);
    setOpen(true);
    try {
      const res = await api.skepticalJudge({
        task_id: Number(contextTaskId) || 0,
        finding_id: fKey,
        title: findingLabel(f),
        vuln_class: f.vulnclass || "",
        severity: f.severity,
        summary: f.summary || "",
        evidence: f.evidence || "",
        screenshot_b64: shotB64 || undefined,
        screenshot_mime: shotMime,
        capture_url: captureUrl.trim() || undefined,
        use_vision: Boolean(shotB64 || captureUrl.trim()),
      });
      onVerdict(fKey, res);
      toast.success(`Skeptical Judge: ${res.score}/10 (${res.verdict})`);
    } catch (e) {
      toast.error("Skeptical Judge failed: " + (e as Error).message);
    } finally {
      setJudging(false);
    }
  }

  return (
    <div className="border-b last:border-b-0">
      <div className="flex w-full items-center gap-3 px-4 py-3 text-sm hover:bg-accent/40">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          className="flex min-w-0 flex-1 items-center gap-3 text-left"
        >
          <ChevronRightIcon
            className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
          />
          <StatusBadge domain="severity" value={f.severity} dot />
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            <div className="flex min-w-0 items-center gap-2">
              <span className="truncate font-medium">{findingLabel(f)}</span>
              {f.inherited && f.source_task_id && (
                <Badge variant="outline" className="shrink-0">
                  Source #{f.source_task_id} · read-only
                </Badge>
              )}
              {verdict && (
                <Badge
                  variant={verdict.verdict === "confirmed" ? "default" : verdict.verdict === "likely_false_positive" ? "destructive" : "secondary"}
                  className="shrink-0 font-mono text-[10px]"
                >
                  {verdict.verdict === "confirmed" ? (
                    <ShieldCheckIcon className="mr-1 size-3" />
                  ) : (
                    <ShieldAlertIcon className="mr-1 size-3" />
                  )}
                  Judge {verdict.score}/10 · {verdict.verdict}
                  {verdict.vision?.ok ? ` · Vision ${verdict.vision.visual_confirmed ? "OK" : "FP"}` : ""}
                </Badge>
              )}
            </div>
            <span className="truncate text-xs text-muted-foreground">{f.summary}</span>
          </div>
        </button>
        <Button
          size="sm"
          variant="outline"
          className="h-7 shrink-0 px-2 text-xs"
          disabled={judging}
          onClick={() => void runJudge()}
          title="ตรวจคัดกรอง False Positive ด้วย Local Skeptical Judge + Vision"
        >
          {judging ? <Loader2Icon className="size-3 animate-spin" /> : <ShieldCheckIcon className="size-3" />}
          Judge
        </Button>
        <Badge variant="outline">Traffic evidence {f.traffic_count ?? 0}</Badge>
        {f.assets && f.assets.length > 0 && (
          <div className="hidden shrink-0 flex-wrap justify-end gap-1 sm:flex">
            {f.assets.slice(0, 2).map((a) => (
              <code
                key={a.id}
                className="max-w-[10rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                title={`${a.type} · ${a.label}`}
              >
                {a.label}
              </code>
            ))}
            {f.assets.length > 2 && <span className="text-xs text-muted-foreground">+{f.assets.length - 2}</span>}
          </div>
        )}
        {f.finding_id && !f.inherited ? (
          <Select value={f.status} onValueChange={(v) => onStatus(f, v as FindingStatus)}>
            <SelectTrigger size="sm" className="h-7 w-28 shrink-0 border-none px-1 shadow-none focus-visible:ring-0">
              <StatusBadge domain="finding" value={f.status} dot />
            </SelectTrigger>
            <SelectContent position="popper" align="end">
              <SelectGroup>
                {FINDING_STATUSES.map((st) => (
                  <SelectItem key={st} value={st}>
                    {statusMeta("finding", st).label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        ) : (
          <StatusBadge domain="finding" value={f.status} dot />
        )}
        <span className="hidden shrink-0 text-xs text-muted-foreground md:block">
          {new Date(f.ts).toLocaleString("zh-CN")}
        </span>
        {f.finding_id && (
          <Link
            href={
              f.inherited
                ? `/function/findings/detail?id=${f.finding_id}&context_task=${contextTaskId}`
                : `/function/findings/detail?id=${f.finding_id}`
            }
            className="text-muted-foreground hover:text-primary inline-flex shrink-0 items-center gap-0.5 text-xs"
            title="View vulnerability details"
          >
            Details
            <ArrowUpRightIcon className="size-3" />
          </Link>
        )}
      </div>
      {open && (
        <div className="bg-muted/30 flex flex-col gap-3 px-4 pb-4 pl-11">
          <div className="rounded-md border bg-card p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-medium text-foreground">
                Skeptical Judge + Local Vision Screenshot Validation
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={fileRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (!file) return;
                    setShotMime(file.type || "image/png");
                    setShotName(file.name);
                    const reader = new FileReader();
                    reader.onload = () => {
                      const raw = String(reader.result || "");
                      setShotB64(raw);
                    };
                    reader.readAsDataURL(file);
                  }}
                />
                <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => fileRef.current?.click()}>
                  <UploadIcon className="size-3" /> {shotName ? `Screenshot: ${shotName}` : "แนบ Screenshot"}
                </Button>
                <Input
                  value={captureUrl}
                  onChange={(e) => setCaptureUrl(e.target.value)}
                  placeholder="หรือใส่ URL ให้ Chromium ถ่ายภาพตรวจ Vision..."
                  className="h-7 w-64 font-mono text-xs"
                />
                <Button size="sm" className="h-7 text-xs" disabled={judging} onClick={() => void runJudge()}>
                  {judging ? <Loader2Icon className="size-3 animate-spin" /> : <CameraIcon className="size-3" />}
                  Run Judge + Vision
                </Button>
              </div>
            </div>

            {verdict && (
              <div className="mt-3 grid gap-2 border-t pt-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={verdict.passed_threshold ? "default" : "destructive"} className="font-mono text-[11px]">
                    Score: {verdict.score}/10 (Threshold: {verdict.threshold}/10)
                  </Badge>
                  {verdict.skeptic_score != null && verdict.auditor_score != null && (
                    <Badge variant="outline" className="font-mono text-[11px]">
                      Skeptic {verdict.skeptic_score} · Auditor {verdict.auditor_score}
                    </Badge>
                  )}
                  <Badge variant="outline" className="font-mono text-[11px]">{verdict.judge_source}</Badge>
                  {verdict.q_learning && verdict.q_learning.learned_fp_risk > 0 && (
                    <Badge variant="destructive" className="font-mono text-[11px]">
                      Q-Learning FP Risk: {Math.round(verdict.q_learning.learned_fp_risk * 100)}% (-{verdict.q_learning.learned_penalty})
                    </Badge>
                  )}
                  {verdict.vision && (
                    <Badge variant={verdict.vision.visual_confirmed ? "default" : "secondary"} className="font-mono text-[11px]">
                      Vision ({verdict.vision.model ?? "local"}): {verdict.vision.ok ? `${verdict.vision.visual_score ?? "?"}/10 · ${verdict.vision.visual_confirmed ? "Confirmed" : "Not Confirmed"}` : verdict.vision.error}
                    </Badge>
                  )}
                </div>
                {verdict.deterministic && verdict.deterministic.triggered_codes.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] font-medium text-destructive">Anti-FP Rules:</span>
                    {verdict.deterministic.triggered_codes.map((code) => (
                      <Badge key={code} variant="destructive" className="font-mono text-[10px]">
                        {code}
                      </Badge>
                    ))}
                  </div>
                )}
                {verdict.reasoning_th && <p className="text-foreground leading-relaxed">{verdict.reasoning_th}</p>}
                {verdict.vision?.reasoning_th && (
                  <p className="text-muted-foreground leading-relaxed">
                    <span className="font-medium text-foreground">Vision:</span> {verdict.vision.reasoning_th}
                  </p>
                )}
                {verdict.fp_signals.length > 0 && (
                  <div className="text-destructive">
                    <span className="font-medium">FP Signals:</span> {verdict.fp_signals.join(" · ")}
                  </div>
                )}
                {verdict.missing_evidence.length > 0 && (
                  <div className="text-muted-foreground">
                    <span className="font-medium text-foreground">หลักฐานที่ควรเพิ่ม:</span> {verdict.missing_evidence.join(" · ")}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* AntiFox-merged Kill-Chain Step-by-Step Evidence & Auto-Enrich Delivery View */}
          {f.finding_id && (
            <div className="rounded-md border bg-card p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-medium text-foreground">
                  Evidence-Driven Kill Chain & Auto-Linked Traffic Packets ({killChain?.steps?.length ?? 0} steps)
                </div>
                <Button size="sm" variant="outline" className="h-7 text-xs" disabled={enriching} onClick={() => void runEnrich()}>
                  {enriching ? <Loader2Icon className="size-3 animate-spin" /> : <ShieldCheckIcon className="size-3" />}
                  Auto-Enrich Kill Chain & CVSS
                </Button>
              </div>
              {killChain?.enrichment && (
                <div className="mt-2.5 grid gap-1.5 rounded-md border bg-muted/30 p-2.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant="default" className="font-mono text-[10px]">
                      CVSS {killChain.enrichment.cvss_score.toFixed(1)}
                    </Badge>
                    {killChain.enrichment.cwe && <Badge variant="outline" className="font-mono text-[10px]">{killChain.enrichment.cwe}</Badge>}
                    {killChain.enrichment.owasp && <Badge variant="secondary" className="font-mono text-[10px]">{killChain.enrichment.owasp}</Badge>}
                    {killChain.enrichment.cvss_vector && <code className="text-[10px] text-muted-foreground">{killChain.enrichment.cvss_vector}</code>}
                  </div>
                  {killChain.enrichment.kill_chain_summary && (
                    <p className="text-foreground"><span className="font-medium">Kill Chain:</span> {killChain.enrichment.kill_chain_summary}</p>
                  )}
                  {killChain.enrichment.impact_summary && (
                    <p className="text-muted-foreground"><span className="font-medium text-foreground">Impact:</span> {killChain.enrichment.impact_summary}</p>
                  )}
                  {killChain.enrichment.remediation_plan && (
                    <p className="whitespace-pre-wrap text-muted-foreground"><span className="font-medium text-foreground">Remediation:</span> {killChain.enrichment.remediation_plan}</p>
                  )}
                </div>
              )}
              {killChain && killChain.steps.length > 0 ? (
                <div className="mt-2.5 grid gap-2">
                  {killChain.steps.map((st) => (
                    <div key={`${st.step_index}-${st.title}`} className="rounded-md border bg-background p-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5">
                          <Badge variant="outline" className="font-mono text-[10px] uppercase">{st.phase}</Badge>
                          <span className="font-medium text-foreground">{st.title}</span>
                        </div>
                        {st.http_status ? (
                          <Badge variant={st.http_status >= 400 ? "destructive" : "secondary"} className="font-mono text-[10px]">
                            {st.http_method} · HTTP {st.http_status} · {st.http_resp_len ?? 0} B
                          </Badge>
                        ) : null}
                      </div>
                      {st.action_desc && <div className="mt-1 font-mono text-[11px] text-muted-foreground break-all">{st.action_desc}</div>}
                      {st.observed_outcome && <div className="mt-0.5 text-[11px] text-foreground">Observed: {st.observed_outcome}</div>}
                      {st.http_resp_head && (
                        <details className="mt-1.5">
                          <summary className="cursor-pointer text-[11px] text-primary">ดู Packet Headers จริง (Request / Response)</summary>
                          <pre className="mt-1 max-h-40 overflow-auto rounded bg-muted/40 p-2 font-mono text-[10px] whitespace-pre-wrap">
                            {st.http_req_head ? `--- REQUEST ---\n${st.http_req_head}\n\n` : ""}--- RESPONSE ---{"\n"}{st.http_resp_head}
                          </pre>
                        </details>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="mt-2 text-muted-foreground">ยังไม่มี Kill-Chain Steps — กด &quot;Auto-Enrich Kill Chain &amp; CVSS&quot; เพื่อสร้างลำดับขั้นตอนจากหลักฐานจริง</p>
              )}
            </div>
          )}

          <div>
            <div className="mb-1 text-xs font-medium text-muted-foreground">Evidence / PoC</div>
            <pre className="overflow-auto rounded-md border bg-background p-3 font-mono text-xs whitespace-pre-wrap">
              {f.evidence}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}

export function FindingsTab({ taskId }: { taskId: string }) {
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [verdicts, setVerdicts] = React.useState<Record<string, SkepticalVerdict>>({});
  const [autoJudging, setAutoJudging] = React.useState(false);
  const [sortPreference, setSortPreference] = useStoredSortPreference(
    FINDING_SORT_PREFERENCE_KEY,
    FINDING_SORT_FIELDS,
    "time",
    "desc",
  );

  const loadVerdicts = React.useCallback(() => {
    api
      .listSkepticalVerdicts(taskId)
      .then((res) => {
        if (res.ok && res.verdicts) {
          setVerdicts(res.verdicts as Record<string, SkepticalVerdict>);
        }
      })
      .catch(() => {});
  }, [taskId]);

  React.useEffect(() => {
    loadVerdicts();
  }, [loadVerdicts]);

  async function runAutoJudgeAll() {
    setAutoJudging(true);
    try {
      const res = await api.autoJudgeTask(taskId, true, true);
      if (res.ok && res.verdicts) {
        setVerdicts(res.verdicts as Record<string, SkepticalVerdict>);
        toast.success(
          `Anti-FP Auto-Judge เสร็จสิ้น: Confirmed ${res.counts.confirmed} · Needs Verify ${res.counts.needs_verification} · Likely FP ${res.counts.likely_false_positive}`,
        );
      }
    } catch (e) {
      toast.error("Auto-Judge failed: " + (e as Error).message);
    } finally {
      setAutoJudging(false);
    }
  }

  const onVerdict = React.useCallback((findingKey: string, next: SkepticalVerdict) => {
    setVerdicts((prev) => ({ ...prev, [findingKey]: next }));
  }, []);

  React.useEffect(() => {
    let active = true;
    const load = () => {
      api
        .findings(taskId)
        .then((fs) => {
          if (active) setFindings(fs);
        })
        .catch(() => {
          // Keep the last successful snapshot during transient refresh failures.
        });
    };
    load();
    const t = setInterval(load, 3000);
    return () => {
      active = false;
      clearInterval(t);
    };
  }, [taskId]);

  const onStatus = React.useCallback(async (f: Finding, next: FindingStatus) => {
    if (f.inherited || !f.finding_id || next === f.status) return;
    const prev = f.status;
    setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: next } : x)));
    try {
      await api.setFindingStatus(f.finding_id, next);
      if (["false_positive", "ignored", "confirmed", "fixed", "resolved"].includes(next)) {
        toast.success(`Marked as "${statusMeta("finding", next).label}" · บันทึกเข้า Q-Learning FP Memory แล้ว`);
      } else {
        toast.success(`Marked as "${statusMeta("finding", next).label}"`);
      }
    } catch (e) {
      setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: prev } : x)));
      toast.error("Update failed: " + (e as Error).message);
    }
  }, []);

  const items = findings
    .filter((f) => f.task_id === taskId || f.inherited)
    .sort((a, b) => {
      const compared = Date.parse(a.ts) - Date.parse(b.ts);
      if (compared !== 0) return sortPreference.direction === "asc" ? compared : -compared;
      return b.id.localeCompare(a.id, undefined, { numeric: true });
    });

  return (
    <Card className="overflow-hidden py-0">
      <CardContent className="px-0">
        <div className="flex items-center gap-3 border-b px-4 py-2 text-xs text-muted-foreground">
          <span className="min-w-0 flex-1">Vulnerabilities</span>
          <Button
            size="sm"
            variant="outline"
            className="h-7 px-2.5 text-xs"
            disabled={autoJudging || items.length === 0}
            onClick={() => void runAutoJudgeAll()}
            title="ตรวจคัดกรอง False Positive ทุก Finding ด้วย Deterministic Traffic Diff + Q-Learning + Local Multi-Persona Judge"
          >
            {autoJudging ? <Loader2Icon className="size-3 animate-spin" /> : <ShieldCheckIcon className="size-3" />}
            Auto-Judge All (Anti-FP)
          </Button>
          <button
            type="button"
            className="inline-flex items-center gap-1 outline-none focus-visible:underline"
            aria-label={`Discovery time currently ${sortPreference.direction === "asc" ? "ascending" : "descending"}, click to toggle sort direction`}
            onClick={() =>
              setSortPreference((current) => ({
                field: "time",
                direction: current.direction === "asc" ? "desc" : "asc",
              }))
            }
          >
            <span>Discovery time</span>
            {sortPreference.direction === "asc" ? (
              <ArrowUpIcon className="size-3.5" />
            ) : (
              <ArrowDownIcon className="size-3.5" />
            )}
          </button>
        </div>
        {items.map((f) => (
          <Row
            key={f.id}
            f={f}
            contextTaskId={taskId}
            onStatus={onStatus}
            verdict={verdicts[f.finding_id || f.id]}
            onVerdict={onVerdict}
          />
        ))}
        {items.length === 0 && (
          <p className="px-4 py-8 text-center text-sm text-muted-foreground">No confirmed findings yet for this task or its directly linked tasks.</p>
        )}
      </CardContent>
    </Card>
  );
}
