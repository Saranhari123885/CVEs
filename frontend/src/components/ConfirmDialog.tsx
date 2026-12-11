import React, { useEffect } from 'react';

export interface ConfirmDialogState {
  title: string;
  message: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => void | Promise<void>;
}

interface Props {
  dialog: ConfirmDialogState | null;
  busy?: boolean;
  onCancel: () => void;
}

export const ConfirmDialog: React.FC<Props> = ({ dialog, busy = false, onCancel }) => {
  useEffect(() => {
    if (!dialog) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) onCancel();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [dialog, busy, onCancel]);

  if (!dialog) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 100,
        background: 'rgba(2, 6, 23, 0.72)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 16,
      }}
      onClick={() => {
        if (!busy) onCancel();
      }}
    >
      <div
        className="panel"
        style={{ maxWidth: 460, width: '100%', marginBottom: 0, borderColor: dialog.danger ? 'rgba(239, 68, 68, 0.5)' : 'var(--border)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="panel-header" style={{ marginBottom: 10 }}>
          <h4 id="confirm-dialog-title" className="panel-title">{dialog.title}</h4>
        </div>
        <p style={{ fontSize: 13, color: 'var(--text-secondary)', whiteSpace: 'pre-line', marginTop: 0, marginBottom: 16 }}>
          {dialog.message}
        </p>
        <div className="controls" style={{ justifyContent: 'flex-end' }}>
          <button type="button" className="btn-secondary" disabled={busy} onClick={onCancel}>
            Cancel
          </button>
          <button
            type="button"
            className="btn"
            disabled={busy}
            style={dialog.danger ? { background: '#dc2626' } : undefined}
            onClick={async () => {
              await dialog.onConfirm();
            }}
          >
            {busy ? 'Processing...' : (dialog.confirmLabel || 'Confirm')}
          </button>
        </div>
      </div>
    </div>
  );
};
