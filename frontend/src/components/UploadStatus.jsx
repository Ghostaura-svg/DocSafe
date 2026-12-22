import React from 'react'
import { LoaderCircle } from 'lucide-react'
export default function UploadStatus({ busy, progress = 0, message, processing = 'Encrypting…' }) {
  if (!busy && !message) return null
  return (
    <div role="status" className={'upload-state ' + (busy ? 'pending' : 'complete')}>
      {busy ? <LoaderCircle /> : <FileCheck />}
      <span>{busy ? (progress < 100 ? 'Uploading ' + progress + '%' : processing) : message}</span>
      <div className="upload-meter" aria-hidden="true">
        <i style={{ transform: 'scaleX(' + (busy ? progress / 100 : 1) + ')' }} />
      </div>
    </div>
  )
}

export function FileCheck() {
  return (
    <svg
      className="file-check"
      aria-hidden="true"
      viewBox="0 0 64 64"
      fill="none"
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <circle cx="32" cy="32" r="28" pathLength="1" strokeWidth="3.5" />
      <path d="M19 33l9 9 18-20" pathLength="1" strokeWidth="5" />
    </svg>
  )
}
