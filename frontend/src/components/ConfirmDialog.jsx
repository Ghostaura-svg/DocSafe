import React, { useEffect } from 'react'
import { AlertCircleIcon } from './Icons'

export default function ConfirmDialog({ open, documentName, busy, onCancel, onConfirm }) {
  useEffect(() => {
    if (!open) return undefined
    function handleKeyDown(event) {
      if (event.key === 'Escape' && !busy) {
        onCancel()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [open, busy, onCancel])

  if (!open) return null

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 backdrop-blur-[1px] p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="delete-dialog-title"
    >
      <div className="w-full max-w-md rounded-xl border border-[#E2E8F0] bg-white p-6 shadow-xl">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-red-50 text-[#DC2626]">
            <AlertCircleIcon className="h-5 w-5" />
          </div>
          <div>
            <h3 id="delete-dialog-title" className="text-base font-semibold text-[#172033]">
              Delete Encrypted Document
            </h3>
            <p className="mt-1.5 text-sm text-[#64748B] leading-relaxed">
              Are you sure you want to permanently delete{' '}
              <span className="font-medium text-[#172033] break-all">{documentName}</span>? Its
              encrypted storage file will be removed and cannot be recovered.
            </p>
          </div>
        </div>

        <div className="mt-6 flex items-center justify-end gap-3">
          <button
            type="button"
            disabled={busy}
            onClick={onCancel}
            className="rounded-lg border border-[#E2E8F0] bg-white px-4 py-2 text-sm font-medium text-[#172033] hover:bg-slate-50 disabled:opacity-50 transition"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={onConfirm}
            className="rounded-lg bg-[#DC2626] px-4 py-2 text-sm font-semibold text-white hover:bg-red-700 disabled:opacity-50 transition"
          >
            {busy ? 'Deleting...' : 'Delete Document'}
          </button>
        </div>
      </div>
    </div>
  )
}
