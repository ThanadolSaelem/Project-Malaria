"use client";

import * as React from "react";

import {
  CheckSquareIcon,
  HistoryIcon,
  Loader2Icon,
  PlusIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  Trash2Icon,
  UserPlusIcon,
  UsersIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";

type RolesRes = Awaited<ReturnType<typeof api.rbacRoles>>;
type UsersRes = Awaited<ReturnType<typeof api.rbacUsers>>;
type AuditRes = Awaited<ReturnType<typeof api.auditLogs>>;

export default function SystemAccessAuditPage() {
  const [roles, setRoles] = React.useState<RolesRes["roles"]>([]);
  const [permissions, setPermissions] = React.useState<RolesRes["permissions"]>([]);
  const [users, setUsers] = React.useState<UsersRes["users"]>([]);
  const [logs, setLogs] = React.useState<AuditRes["logs"]>([]);
  const [logTotal, setLogTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState<string | null>(null);

  // Create user form
  const [newUser, setNewUser] = React.useState("");
  const [newDisplay, setNewDisplay] = React.useState("");
  const [newPass, setNewPass] = React.useState("");
  const [newRoleId, setNewRoleId] = React.useState("role_operator");

  // Role editor form
  const [editRoleId, setEditRoleId] = React.useState("");
  const [editRoleName, setEditRoleName] = React.useState("");
  const [editRoleDesc, setEditRoleDesc] = React.useState("");
  const [editRoleScope, setEditRoleScope] = React.useState("all");
  const [editRolePerms, setEditRolePerms] = React.useState<Set<string>>(new Set());

  // Audit filter
  const [auditCat, setAuditCat] = React.useState("all");

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [rRes, uRes, aRes] = await Promise.all([
        api.rbacRoles(),
        api.rbacUsers(),
        api.auditLogs({ category: auditCat === "all" ? "" : auditCat, limit: 120 }),
      ]);
      setRoles(rRes.roles ?? []);
      setPermissions(rRes.permissions ?? []);
      setUsers(uRes.users ?? []);
      setLogs(aRes.logs ?? []);
      setLogTotal(aRes.total ?? 0);
    } catch (e) {
      toast.error("โหลดข้อมูล Access & Audit ไม่สำเร็จ: " + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [auditCat]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const permsByGroup = React.useMemo(() => {
    const map: Record<string, RolesRes["permissions"]> = {};
    for (const p of permissions) {
      if (!map[p.group]) map[p.group] = [];
      map[p.group].push(p);
    }
    return Object.entries(map);
  }, [permissions]);

  function selectRoleForEdit(r: RolesRes["roles"][number]) {
    setEditRoleId(r.id);
    setEditRoleName(r.name);
    setEditRoleDesc(r.description);
    setEditRoleScope(r.scope);
    setEditRolePerms(new Set(r.permissions));
  }

  function resetRoleEditor() {
    setEditRoleId("");
    setEditRoleName("");
    setEditRoleDesc("");
    setEditRoleScope("all");
    setEditRolePerms(new Set(["task:read", "finding:read", "report:read"]));
  }

  async function createUser() {
    if (!newUser.trim() || newPass.length < 8) {
      toast.error("ระบุ Username และ Password อย่างน้อย 8 ตัวอักษร");
      return;
    }
    setBusy("create-user");
    try {
      await api.rbacCreateUser({
        username: newUser.trim(),
        display_name: newDisplay.trim() || newUser.trim(),
        password: newPass,
        role_ids: [newRoleId],
      });
      setNewUser("");
      setNewDisplay("");
      setNewPass("");
      toast.success("สร้างผู้ใช้งานเรียบร้อย");
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function saveRole() {
    if (!editRoleName.trim()) {
      toast.error("ระบุชื่อ Role");
      return;
    }
    setBusy("save-role");
    try {
      await api.rbacSaveRole({
        id: editRoleId || undefined,
        name: editRoleName.trim(),
        description: editRoleDesc.trim(),
        scope: editRoleScope,
        permissions: [...editRolePerms],
      });
      toast.success("บันทึก Role & Permission Matrix เรียบร้อย");
      resetRoleEditor();
      await loadAll();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-5 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold">
            <ShieldCheckIcon className="size-5" /> Multi-User RBAC & Security Audit Center
          </h1>
          <p className="text-muted-foreground text-sm">
            จัดการบัญชีผู้ใช้งานทีม SecOps, ตารางสิทธิ์แบบ Permission Matrix และประวัติการใช้งานระบบ (Audit Trail)
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading}>
          {loading ? <Loader2Icon className="size-4 animate-spin" /> : <RefreshCwIcon className="size-4" />}
          Refresh
        </Button>
      </div>

      <Tabs defaultValue="users" className="w-full">
        <TabsList>
          <TabsTrigger value="users" className="gap-1.5">
            <UsersIcon className="size-3.5" /> Users ({users.length})
          </TabsTrigger>
          <TabsTrigger value="roles" className="gap-1.5">
            <CheckSquareIcon className="size-3.5" /> Roles & Permission Matrix ({roles.length})
          </TabsTrigger>
          <TabsTrigger value="audit" className="gap-1.5">
            <HistoryIcon className="size-3.5" /> Audit Logs ({logTotal})
          </TabsTrigger>
        </TabsList>

        {/* TAB 1: USERS */}
        <TabsContent value="users" className="mt-4 grid gap-4">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-2 text-sm">
                <UserPlusIcon className="size-4" /> เพิ่มบัญชีผู้ใช้งานใหม่ (Team Member)
              </CardTitle>
              <CardDescription className="text-xs">
                บัญชี <code>ARTEX</code> หลักยังคงใช้งานเป็น Super Admin ได้ตามปกติ — บัญชีที่สร้างที่นี่สามารถล็อกอินเข้าหน้า <code>/login</code> ด้วยสิทธิ์ตาม Role ได้ทันที
              </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-2 sm:grid-cols-5">
              <Input placeholder="username (เช่น somchai)" value={newUser} onChange={(e) => setNewUser(e.target.value)} />
              <Input placeholder="ชื่อแสดงผล (Display Name)" value={newDisplay} onChange={(e) => setNewDisplay(e.target.value)} />
              <Input type="password" placeholder="password (≥8 ตัวอักษร)" value={newPass} onChange={(e) => setNewPass(e.target.value)} />
              <Select value={newRoleId} onValueChange={setNewRoleId}>
                <SelectTrigger><SelectValue placeholder="เลือก Role" /></SelectTrigger>
                <SelectContent>
                  {roles.map((r) => (
                    <SelectItem key={r.id} value={r.id}>{r.name}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button disabled={busy !== null} onClick={() => void createUser()}>
                {busy === "create-user" ? <Loader2Icon className="size-4 animate-spin" /> : <PlusIcon className="size-4" />}
                Create User
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-sm">รายชื่อผู้ใช้งานทั้งหมด</CardTitle>
            </CardHeader>
            <CardContent className="divide-y text-sm">
              {users.length === 0 ? (
                <div className="py-6 text-center text-xs text-muted-foreground">
                  ยังไม่มีผู้ใช้งานเพิ่มเติม (กำลังใช้งานด้วยบัญชี Super Admin <code>ARTEX</code>)
                </div>
              ) : (
                users.map((u) => (
                  <div key={u.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <code className="font-medium">{u.username}</code>
                      <span className="text-muted-foreground text-xs">{u.display_name}</span>
                      {(u.role_names ?? []).map((rn) => (
                        <Badge key={rn} variant="secondary" className="font-mono text-[11px]">{rn}</Badge>
                      ))}
                      {!u.enabled && <Badge variant="destructive" className="text-[10px]">DISABLED</Badge>}
                    </div>
                    <div className="flex items-center gap-2">
                      <Switch
                        checked={u.enabled}
                        onCheckedChange={(checked) => {
                          void api.rbacUpdateUser(u.id, { enabled: checked }).then(() => {
                            toast.success(checked ? `เปิดใช้งาน ${u.username}` : `ปิดการใช้งาน ${u.username}`);
                            void loadAll();
                          });
                        }}
                      />
                      <Button
                        size="icon"
                        variant="ghost"
                        className="size-7 text-muted-foreground hover:text-destructive"
                        onClick={() => {
                          void api.rbacDeleteUser(u.id).then(() => {
                            toast.success(`ลบผู้ใช้ ${u.username} แล้ว`);
                            void loadAll();
                          });
                        }}
                      >
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </div>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* TAB 2: ROLES & PERMISSION MATRIX */}
        <TabsContent value="roles" className="mt-4 grid gap-4 md:grid-cols-[320px_1fr]">
          <Card>
            <CardHeader className="flex-row items-center justify-between pb-3">
              <CardTitle className="text-sm">Roles</CardTitle>
              <Button size="sm" variant="outline" className="h-7 text-xs" onClick={resetRoleEditor}>
                <PlusIcon className="size-3" /> New Role
              </Button>
            </CardHeader>
            <CardContent className="grid gap-2">
              {roles.map((r) => (
                <div
                  key={r.id}
                  onClick={() => selectRoleForEdit(r)}
                  className="cursor-pointer rounded-md border p-2.5 text-xs transition hover:bg-accent/50"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold">{r.name}</span>
                    <div className="flex items-center gap-1">
                      {r.is_system && <Badge variant="secondary" className="text-[10px]">SYSTEM</Badge>}
                      <Badge variant="outline" className="font-mono text-[10px]">{r.permissions.length} perms</Badge>
                    </div>
                  </div>
                  <p className="mt-1 text-muted-foreground">{r.description}</p>
                </div>
              ))}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-sm">
                {editRoleId ? `แก้ไขสิทธิ์ Role: ${editRoleName}` : "สร้าง Custom Role & Permission Matrix"}
              </CardTitle>
              <CardDescription className="text-xs">
                เลือกสิทธิ์แบบละเอียดรายโมดูล (Tasks, Findings, Reports, Knowledge RAG, Sandbox, Egress Proxy, RBAC)
              </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-4">
              <div className="grid gap-2 sm:grid-cols-3">
                <Input placeholder="ชื่อ Role (เช่น pentest-lead)" value={editRoleName} onChange={(e) => setEditRoleName(e.target.value)} />
                <Input placeholder="คำอธิบาย" value={editRoleDesc} onChange={(e) => setEditRoleDesc(e.target.value)} />
                <Select value={editRoleScope} onValueChange={setEditRoleScope}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">Scope: All Resources</SelectItem>
                    <SelectItem value="assigned">Scope: Assigned Only</SelectItem>
                    <SelectItem value="own">Scope: Own Only</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                {permsByGroup.map(([group, items]) => (
                  <div key={group} className="rounded-md border p-3">
                    <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">{group}</div>
                    <div className="grid gap-2">
                      {items.map((p) => (
                        <label key={p.key} className="flex items-start gap-2 text-xs">
                          <Checkbox
                            checked={editRolePerms.has(p.key)}
                            onCheckedChange={(checked) => {
                              setEditRolePerms((prev) => {
                                const next = new Set(prev);
                                if (checked) next.add(p.key);
                                else next.delete(p.key);
                                return next;
                              });
                            }}
                          />
                          <span>
                            <code className="font-mono font-medium">{p.key}</code>
                            <span className="block text-[11px] text-muted-foreground">{p.description}</span>
                          </span>
                        </label>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
              <div className="flex items-center justify-end gap-2">
                {editRoleId && !roles.find((r) => r.id === editRoleId)?.is_system && (
                  <Button
                    variant="destructive"
                    size="sm"
                    onClick={() => {
                      void api.rbacDeleteRole(editRoleId).then(() => {
                        toast.success("ลบ Role แล้ว");
                        resetRoleEditor();
                        void loadAll();
                      });
                    }}
                  >
                    Delete Role
                  </Button>
                )}
                <Button size="sm" disabled={busy !== null} onClick={() => void saveRole()}>
                  {busy === "save-role" && <Loader2Icon className="size-3.5 animate-spin" />}
                  Save Role Matrix
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* TAB 3: AUDIT LOGS */}
        <TabsContent value="audit" className="mt-4">
          <Card>
            <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 pb-3">
              <div>
                <CardTitle className="text-sm">Security Audit Trail</CardTitle>
                <CardDescription className="text-xs">บันทึกการล็อกอิน การปรับสถานะ Finding การแก้สิทธิ์ RBAC การอัปโหลดเอกสาร และการทดสอบ Egress Proxy</CardDescription>
              </div>
              <Select value={auditCat} onValueChange={setAuditCat}>
                <SelectTrigger className="h-8 w-44 text-xs"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Categories</SelectItem>
                  <SelectItem value="auth">Auth / Login</SelectItem>
                  <SelectItem value="finding">Findings</SelectItem>
                  <SelectItem value="rbac">RBAC</SelectItem>
                  <SelectItem value="knowledge">Knowledge Docs</SelectItem>
                  <SelectItem value="network">Egress Proxy</SelectItem>
                </SelectContent>
              </Select>
            </CardHeader>
            <CardContent className="divide-y font-mono text-xs">
              {logs.length === 0 ? (
                <div className="py-6 text-center text-muted-foreground">ยังไม่มีบันทึก Audit Log ในหมวดนี้</div>
              ) : (
                logs.map((lg) => (
                  <div key={lg.id} className="flex flex-wrap items-center gap-2 py-2">
                    <span className="text-muted-foreground">{new Date(lg.created_at).toLocaleString()}</span>
                    <Badge variant={lg.result === "success" ? "outline" : "destructive"} className="text-[10px]">
                      {lg.result}
                    </Badge>
                    <Badge variant="secondary" className="text-[10px]">{lg.category}:{lg.action}</Badge>
                    <span className="font-semibold text-foreground">{lg.actor}</span>
                    {lg.ip && <span className="text-muted-foreground">({lg.ip})</span>}
                    <span className="text-foreground">{lg.message}</span>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
