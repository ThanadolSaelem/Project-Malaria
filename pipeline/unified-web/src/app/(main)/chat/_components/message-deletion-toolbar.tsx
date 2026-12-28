"use client";

import * as React from "react";
import { CheckSquareIcon, Loader2Icon, Trash2Icon, XIcon } from "lucide-react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";

export function MessageDeletionToolbar({
  active,
  selectedCount,
  totalTurns,
  busy,
  onSelectAll,
  onClearSelection,
  onCancel,
  onConfirmDelete,
}: {
  active: boolean;
  selectedCount: number;
  totalTurns: number;
  busy: boolean;
  onSelectAll: () => void;
  onClearSelection: () => void;
  onCancel: () => void;
  onConfirmDelete: () => Promise<void>;
}) {
  const [confirmOpen, setConfirmOpen] = React.useState(false);

  React.useEffect(() => {
    if (!active) setConfirmOpen(false);
  }, [active]);

  if (!active) return null;

  const allSelected = totalTurns > 0 && selectedCount >= totalTurns;

  return (
    <>
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-t bg-muted/40 px-4 py-2">
        <div className="mr-auto flex items-center gap-2 text-xs">
          <span className="font-medium text-foreground tabular-nums">
            เลือกแล้ว {selectedCount} / {totalTurns} รอบสนทนา
          </span>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-6 gap-1 px-2 text-xs text-muted-foreground"
            disabled={busy || totalTurns === 0}
            onClick={allSelected ? onClearSelection : onSelectAll}
          >
            <CheckSquareIcon className="size-3" />
            {allSelected ? "ล้างการเลือก" : "เลือกทั้งหมด"}
          </Button>
        </div>

        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-7 gap-1 px-2.5 text-xs"
          disabled={busy}
          onClick={onCancel}
        >
          <XIcon className="size-3" />
          ยกเลิก
        </Button>

        <Button
          type="button"
          variant="destructive"
          size="sm"
          className="h-7 gap-1 px-2.5 text-xs"
          disabled={busy || selectedCount === 0}
          onClick={() => setConfirmOpen(true)}
        >
          {busy ? <Loader2Icon className="size-3 animate-spin" /> : <Trash2Icon className="size-3" />}
          ลบ {selectedCount} รอบ
        </Button>
      </div>

      <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>ยืนยันการลบ {selectedCount} รอบสนทนา?</AlertDialogTitle>
            <AlertDialogDescription>
              ระบบจะลบทั้งข้อความที่แสดงในหน้าแชทและประวัติบริบทที่โมเดลจดจำ (LLM transcript) ของรอบที่เลือกอย่างถาวร ไม่สามารถย้อนกลับได้
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>ยกเลิก</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={busy || selectedCount === 0}
              onClick={(e) => {
                e.preventDefault();
                void onConfirmDelete().then(() => setConfirmOpen(false));
              }}
            >
              {busy && <Loader2Icon className="mr-1 size-3.5 animate-spin" />}
              ยืนยันลบถาวร
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
