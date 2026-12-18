import { useEffect, useId, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Button } from "./Button";

export interface DialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: ReactNode;
  footer?: ReactNode;
  maxWidth?: number;
  dismissible?: boolean;
}

export function Dialog({
  open,
  onClose,
  title,
  subtitle,
  children,
  footer,
  maxWidth = 480,
  dismissible = true,
}: DialogProps) {
  const titleId = useId();

  useEffect(() => {
    if (!open || !dismissible) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, dismissible, onClose]);

  if (!open) return null;

  const content = (
    <div
      className="ot-dialog-backdrop"
      onMouseDown={(e) => {
        if (dismissible && e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        className="ot-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        style={{ maxWidth }}
      >
        <div className="ot-dialog-head">
          <div>
            <h2 id={titleId} className="ot-dialog-title">
              {title}
            </h2>
            {subtitle ? <p className="ot-dialog-subtitle">{subtitle}</p> : null}
          </div>
          <button
            type="button"
            className="ot-dialog-close"
            aria-label="Close dialog"
            disabled={!dismissible}
            onClick={() => {
              if (dismissible) onClose();
            }}
          >
            ×
          </button>
        </div>
        <div className="ot-dialog-body">{children}</div>
        {footer ? <div className="ot-dialog-foot">{footer}</div> : null}
      </div>
    </div>
  );

  return typeof document !== "undefined" && document.body
    ? createPortal(content, document.body)
    : content;
}

export interface ConfirmDialogProps {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: string;
  description: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: "primary" | "danger";
  busy?: boolean;
}

export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  description,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  variant = "danger",
  busy = false,
}: ConfirmDialogProps) {
  return (
    <Dialog
      open={open}
      onClose={onClose}
      dismissible={!busy}
      title={title}
      maxWidth={440}
      footer={
        <>
          <Button size="sm" onClick={onClose} disabled={busy}>
            {cancelLabel}
          </Button>
          <Button
            size="sm"
            variant={variant}
            onClick={onConfirm}
            disabled={busy}
          >
            {busy ? "Working…" : confirmLabel}
          </Button>
        </>
      }
    >
      <div style={{ color: "var(--ot-ink-secondary)", lineHeight: 1.55 }}>
        {description}
      </div>
    </Dialog>
  );
}
