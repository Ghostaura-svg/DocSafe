import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  deleteDocument,
  downloadDocument,
  fetchUploadPolicy,
  listAuditLogs,
  listDocuments,
  uploadDocument,
} from '../api/client'
import ConfirmDialog from './ConfirmDialog'
import {
  ActivityIcon,
  AlertCircleIcon,
  CheckCircleIcon,
  ClockIcon,
  DownloadIcon,
  FileTextIcon,
  FolderLockIcon,
  LockIcon,
  LogOutIcon,
  MenuIcon,
  ShieldCheckIcon,
  TrashIcon,
  UploadCloudIcon,
  XIcon,
} from './Icons'

const FALLBACK_POLICY = {
  max_upload_size_bytes: 10 * 1024 * 1024,
  allowed_extensions: [
    '.pdf',
    '.txt',
    '.md',
    '.csv',
    '.json',
    '.doc',
    '.docx',
    '.xls',
    '.xlsx',
    '.png',
    '.jpg',
    '.jpeg',
  ],
}

function formatBytes(bytes) {
  if (!bytes) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const value = bytes / Math.pow(1024, i)
  return `${value.toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

function formatDate(iso) {
  return new Date(iso).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

function getFileTypeLabel(filename, contentType) {
  const parts = (filename || '').split('.')
  if (parts.length > 1) {
    return parts.pop().toUpperCase()
  }
  return contentType || 'FILE'
}

function outcomeBadgeClass(outcome) {
  if (outcome === 'SUCCESS') {
    return 'border-green-200 bg-green-50 text-[#16A34A]'
  }
  if (outcome === 'FAILURE' || outcome === 'DENIED') {
    return 'border-red-200 bg-red-50 text-[#DC2626]'
  }
  return 'border-blue-200 bg-blue-50 text-[#2563EB]'
}

function formatEventTitle(eventType) {
  return (eventType || '')
    .toLowerCase()
    .split('_')
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ')
}

export default function VaultDashboard({ user, token, onLogout, dbStatus }) {
  const [activeNav, setActiveNav] = useState('vault')
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const [documents, setDocuments] = useState([])
  const [auditLogs, setAuditLogs] = useState([])
  const [policy, setPolicy] = useState(FALLBACK_POLICY)
  const [loadingDocs, setLoadingDocs] = useState(true)
  const [loadingLogs, setLoadingLogs] = useState(true)

  const [selectedFile, setSelectedFile] = useState(null)
  const [isDragging, setIsDragging] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [uploadProgress, setUploadProgress] = useState(0)

  const [busyDocId, setBusyDocId] = useState(null)
  const [deleteTarget, setDeleteTarget] = useState(null)
  const [deleting, setDeleting] = useState(false)

  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const fileInputRef = useRef(null)

  const refreshData = useCallback(async () => {
    setLoadingDocs(true)
    setLoadingLogs(true)
    try {
      const [docsData, logsData, policyData] = await Promise.all([
        listDocuments(token, onLogout),
        listAuditLogs(token, 50, onLogout),
        fetchUploadPolicy(token, onLogout).catch(() => FALLBACK_POLICY),
      ])
      setDocuments(docsData.items || [])
      setAuditLogs(logsData.items || [])
      if (policyData?.allowed_extensions) {
        setPolicy(policyData)
      }
    } catch (err) {
      setError(err.message || 'Failed to load vault data.')
    } finally {
      setLoadingDocs(false)
      setLoadingLogs(false)
    }
  }, [token, onLogout])

  useEffect(() => {
    refreshData()
  }, [refreshData])

  const summaryStats = useMemo(() => {
    const sevenDaysAgo = Date.now() - 7 * 24 * 60 * 60 * 1000
    const encryptedCount = documents.filter(
      (doc) => doc.encryption_algorithm === 'AES-256-GCM',
    ).length
    const recentCount = documents.filter(
      (doc) => new Date(doc.created_at).getTime() >= sevenDaysAgo,
    ).length
    return {
      total: documents.length,
      encrypted: encryptedCount,
      recent: recentCount,
    }
  }, [documents])

  const maxSizeMb = Math.round(policy.max_upload_size_bytes / (1024 * 1024))

  function selectCandidateFile(file) {
    setError('')
    setSuccess('')
    if (!file) {
      setSelectedFile(null)
      return
    }
    if (file.size === 0) {
      setSelectedFile(null)
      setError('Empty files cannot be uploaded.')
      return
    }
    if (file.size > policy.max_upload_size_bytes) {
      setSelectedFile(null)
      setError(`File exceeds the maximum allowed size of ${maxSizeMb} MB.`)
      return
    }
    const dotIndex = file.name.lastIndexOf('.')
    const ext = dotIndex >= 0 ? file.name.slice(dotIndex).toLowerCase() : ''
    if (!policy.allowed_extensions.includes(ext)) {
      setSelectedFile(null)
      setError(
        `Unsupported file extension "${ext || 'none'}". Allowed: ${policy.allowed_extensions.join(', ')}`,
      )
      return
    }
    setSelectedFile(file)
  }

  function handleDrop(event) {
    event.preventDefault()
    setIsDragging(false)
    const dropped = event.dataTransfer?.files?.[0]
    selectCandidateFile(dropped || null)
  }

  async function handleUpload(event) {
    event.preventDefault()
    if (!selectedFile) {
      setError('Please select a document to upload.')
      return
    }
    setError('')
    setSuccess('')
    setUploading(true)
    setUploadProgress(0)
    try {
      const created = await uploadDocument(token, selectedFile, {
        onProgress: setUploadProgress,
        onUnauthorized: onLogout,
      })
      setSuccess(`"${created.original_filename}" uploaded and encrypted with AES-256-GCM.`)
      setSelectedFile(null)
      if (fileInputRef.current) {
        fileInputRef.current.value = ''
      }
      await refreshData()
    } catch (err) {
      setError(err.message || 'Upload failed.')
    } finally {
      setUploading(false)
      setUploadProgress(0)
    }
  }

  async function handleDownload(doc) {
    setError('')
    setSuccess('')
    setBusyDocId(doc.id)
    try {
      await downloadDocument(token, doc.id, doc.original_filename, onLogout)
      setSuccess(`Integrity verified and decrypted "${doc.original_filename}".`)
      await refreshData()
    } catch (err) {
      setError(err.message || 'Download failed.')
      await refreshData()
    } finally {
      setBusyDocId(null)
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return
    setError('')
    setSuccess('')
    setDeleting(true)
    try {
      await deleteDocument(token, deleteTarget.id, onLogout)
      const deletedName = deleteTarget.original_filename
      setDeleteTarget(null)
      setSuccess(`Deleted "${deletedName}" and removed its encrypted storage file.`)
      await refreshData()
    } catch (err) {
      setError(err.message || 'Delete failed.')
      setDeleteTarget(null)
    } finally {
      setDeleting(false)
    }
  }

  function switchNav(next) {
    setActiveNav(next)
    setMobileMenuOpen(false)
  }

  const isConnected = dbStatus === 'connected'

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between p-5">
      <div className="space-y-6">
        <div className="flex items-center gap-2.5 px-1">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#2563EB] text-white shadow-sm">
            <ShieldCheckIcon className="h-5 w-5" />
          </div>
          <div>
            <p className="text-base font-bold text-[#172033] leading-none">DocuSafe</p>
            <p className="mt-1 text-xs text-[#64748B]">Encrypted Vault</p>
          </div>
        </div>

        <nav className="space-y-1" aria-label="Primary navigation">
          <button
            type="button"
            onClick={() => switchNav('vault')}
            className={`w-full flex items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-medium transition ${
              activeNav === 'vault'
                ? 'bg-[#2563EB]/10 text-[#2563EB]'
                : 'text-[#64748B] hover:bg-slate-100 hover:text-[#172033]'
            }`}
          >
            <FolderLockIcon className="h-4 w-4" />
            <span>Vault</span>
          </button>

          <button
            type="button"
            onClick={() => switchNav('activity')}
            className={`w-full flex items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-medium transition ${
              activeNav === 'activity'
                ? 'bg-[#2563EB]/10 text-[#2563EB]'
                : 'text-[#64748B] hover:bg-slate-100 hover:text-[#172033]'
            }`}
          >
            <ActivityIcon className="h-4 w-4" />
            <span>Security Activity</span>
          </button>
        </nav>
      </div>

      <div className="border-t border-[#E2E8F0] pt-4 space-y-3">
        <div className="px-1">
          <p className="text-sm font-semibold text-[#172033] truncate">{user.full_name}</p>
          <p className="text-xs text-[#64748B] truncate">{user.email}</p>
        </div>
        <button
          type="button"
          onClick={onLogout}
          className="w-full flex items-center justify-center gap-2 rounded-xl border border-[#E2E8F0] bg-white px-3.5 py-2 text-sm font-medium text-[#172033] hover:bg-slate-50 transition"
        >
          <LogOutIcon className="h-4 w-4 text-[#64748B]" />
          <span>Sign Out</span>
        </button>
      </div>
    </div>
  )

  return (
    <div className="min-h-screen bg-[#F7F9FC] text-[#172033] flex flex-col lg:flex-row">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block lg:w-64 lg:shrink-0 border-r border-[#E2E8F0] bg-white">
        <div className="sticky top-0 h-screen">{sidebarContent}</div>
      </aside>

      {/* Mobile Header & Collapsible Nav */}
      <div className="lg:hidden border-b border-[#E2E8F0] bg-white">
        <div className="flex items-center justify-between px-4 py-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#2563EB] text-white">
              <ShieldCheckIcon className="h-4 w-4" />
            </div>
            <span className="text-base font-bold text-[#172033]">DocuSafe</span>
          </div>
          <button
            type="button"
            onClick={() => setMobileMenuOpen((prev) => !prev)}
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            className="rounded-lg border border-[#E2E8F0] p-2 text-[#172033] hover:bg-slate-50"
          >
            {mobileMenuOpen ? <XIcon className="h-5 w-5" /> : <MenuIcon className="h-5 w-5" />}
          </button>
        </div>

        {mobileMenuOpen && (
          <div className="border-t border-[#E2E8F0] bg-white px-4 py-3 space-y-2">
            <button
              type="button"
              onClick={() => switchNav('vault')}
              className={`w-full flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium ${
                activeNav === 'vault'
                  ? 'bg-[#2563EB]/10 text-[#2563EB]'
                  : 'text-[#64748B] hover:bg-slate-50'
              }`}
            >
              <FolderLockIcon className="h-4 w-4" />
              <span>Vault</span>
            </button>
            <button
              type="button"
              onClick={() => switchNav('activity')}
              className={`w-full flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium ${
                activeNav === 'activity'
                  ? 'bg-[#2563EB]/10 text-[#2563EB]'
                  : 'text-[#64748B] hover:bg-slate-50'
              }`}
            >
              <ActivityIcon className="h-4 w-4" />
              <span>Security Activity</span>
            </button>
            <div className="border-t border-[#E2E8F0] pt-2.5 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <p className="text-xs font-semibold text-[#172033] truncate">{user.full_name}</p>
                <p className="text-xs text-[#64748B] truncate">{user.email}</p>
              </div>
              <button
                type="button"
                onClick={onLogout}
                className="shrink-0 inline-flex items-center gap-1.5 rounded-lg border border-[#E2E8F0] px-3 py-1.5 text-xs font-medium text-[#172033] hover:bg-slate-50"
              >
                <LogOutIcon className="h-3.5 w-3.5" />
                <span>Sign Out</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Main Content */}
      <main className="flex-1 min-w-0">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-6 sm:py-8 space-y-6">
          {/* Page Header */}
          <header className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
            <div>
              <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-[#172033]">
                {activeNav === 'vault' ? 'My Secure Vault' : 'Security Activity'}
              </h1>
              <p className="mt-1 text-sm text-[#64748B]">
                {activeNav === 'vault'
                  ? 'Manage your encrypted documents in one secure place.'
                  : 'Review authentication, document, and integrity events for your account.'}
              </p>
            </div>

            <div className="inline-flex self-start sm:self-auto items-center gap-2 rounded-full border border-[#E2E8F0] bg-white px-3.5 py-1.5 text-xs text-[#64748B] shadow-sm">
              <span
                className={`h-2 w-2 rounded-full ${
                  isConnected ? 'bg-[#16A34A]' : 'bg-amber-500'
                }`}
              />
              <span>
                {isConnected ? 'Vault API & PostgreSQL connected' : `Backend: ${dbStatus}`}
              </span>
            </div>
          </header>

          {/* Notifications */}
          {error && (
            <div
              role="alert"
              className="flex items-start justify-between gap-4 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-[#DC2626]"
            >
              <div className="flex items-start gap-2.5">
                <AlertCircleIcon className="h-4 w-4 mt-0.5 shrink-0" />
                <span>{error}</span>
              </div>
              <button
                type="button"
                onClick={() => setError('')}
                className="text-xs font-medium text-[#DC2626] hover:underline shrink-0"
              >
                Dismiss
              </button>
            </div>
          )}

          {success && (
            <div
              role="status"
              className="flex items-start justify-between gap-4 rounded-xl border border-green-200 bg-green-50 px-4 py-3 text-sm text-[#16A34A]"
            >
              <div className="flex items-start gap-2.5">
                <CheckCircleIcon className="h-4 w-4 mt-0.5 shrink-0" />
                <span>{success}</span>
              </div>
              <button
                type="button"
                onClick={() => setSuccess('')}
                className="text-xs font-medium text-[#16A34A] hover:underline shrink-0"
              >
                Dismiss
              </button>
            </div>
          )}

          {activeNav === 'vault' ? (
            <>
              {/* Summary Cards */}
              <section className="grid gap-4 sm:grid-cols-3">
                <div className="rounded-xl border border-[#E2E8F0] bg-white p-5 shadow-sm flex items-center justify-between">
                  <div>
                    <p className="text-xs font-medium uppercase tracking-wide text-[#64748B]">
                      Total Documents
                    </p>
                    <p className="mt-1.5 text-2xl font-bold text-[#172033]">
                      {loadingDocs ? '—' : summaryStats.total}
                    </p>
                  </div>
                  <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#2563EB]/10 text-[#2563EB]">
                    <FileTextIcon className="h-5 w-5" />
                  </div>
                </div>

                <div className="rounded-xl border border-[#E2E8F0] bg-white p-5 shadow-sm flex items-center justify-between">
                  <div>
                    <p className="text-xs font-medium uppercase tracking-wide text-[#64748B]">
                      Encrypted Documents
                    </p>
                    <p className="mt-1.5 text-2xl font-bold text-[#172033]">
                      {loadingDocs ? '—' : summaryStats.encrypted}
                    </p>
                  </div>
                  <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#0F9D8A]/10 text-[#0F9D8A]">
                    <LockIcon className="h-5 w-5" />
                  </div>
                </div>

                <div className="rounded-xl border border-[#E2E8F0] bg-white p-5 shadow-sm flex items-center justify-between">
                  <div>
                    <p className="text-xs font-medium uppercase tracking-wide text-[#64748B]">
                      Recent Uploads (7d)
                    </p>
                    <p className="mt-1.5 text-2xl font-bold text-[#172033]">
                      {loadingDocs ? '—' : summaryStats.recent}
                    </p>
                  </div>
                  <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-slate-100 text-[#172033]">
                    <ClockIcon className="h-5 w-5" />
                  </div>
                </div>
              </section>

              {/* Document Upload Card */}
              <section className="rounded-xl border border-[#E2E8F0] bg-white p-6 shadow-sm">
                <form onSubmit={handleUpload} className="space-y-4">
                  <div
                    onDragOver={(e) => {
                      e.preventDefault()
                      setIsDragging(true)
                    }}
                    onDragLeave={() => setIsDragging(false)}
                    onDrop={handleDrop}
                    onClick={() => fileInputRef.current?.click()}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault()
                        fileInputRef.current?.click()
                      }
                    }}
                    role="button"
                    tabIndex={0}
                    aria-label="Choose or drop a document to upload"
                    className={`cursor-pointer rounded-xl border-2 border-dashed p-6 sm:p-8 text-center transition ${
                      isDragging
                        ? 'border-[#2563EB] bg-blue-50/50'
                        : 'border-[#E2E8F0] bg-[#F7F9FC]/70 hover:border-[#2563EB]/60 hover:bg-slate-50'
                    }`}
                  >
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept={policy.allowed_extensions.join(',')}
                      onChange={(e) => selectCandidateFile(e.target.files?.[0] || null)}
                      className="sr-only"
                    />
                    <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-[#2563EB]/10 text-[#2563EB]">
                      <UploadCloudIcon className="h-6 w-6" />
                    </div>
                    <p className="mt-3 text-sm font-semibold text-[#172033]">
                      Drag and drop your document here.
                    </p>
                    <p className="mt-1 text-xs text-[#64748B]">
                      Click to browse files · Maximum file size: {maxSizeMb} MB.
                    </p>
                    <p className="mt-2 text-xs text-[#64748B]">
                      Allowed types: {policy.allowed_extensions.join(', ')}
                    </p>
                  </div>

                  {selectedFile && (
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-[#E2E8F0] bg-[#F7F9FC] px-4 py-3">
                      <div className="flex items-center gap-3 min-w-0">
                        <FileTextIcon className="h-5 w-5 shrink-0 text-[#2563EB]" />
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-[#172033] truncate">
                            {selectedFile.name}
                          </p>
                          <p className="text-xs text-[#64748B]">{formatBytes(selectedFile.size)}</p>
                        </div>
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={uploading}
                          onClick={() => {
                            setSelectedFile(null)
                            if (fileInputRef.current) fileInputRef.current.value = ''
                          }}
                          className="rounded-lg border border-[#E2E8F0] bg-white px-3 py-2 text-xs font-medium text-[#64748B] hover:text-[#172033] disabled:opacity-50"
                        >
                          Clear
                        </button>
                        <button
                          type="submit"
                          disabled={uploading}
                          className="rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-60 transition"
                        >
                          {uploading ? `Uploading (${uploadProgress}%)` : 'Encrypt & Upload'}
                        </button>
                      </div>
                    </div>
                  )}

                  {uploading && (
                    <div className="space-y-1.5">
                      <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200">
                        <div
                          className="h-full bg-[#2563EB] transition-all duration-150"
                          style={{ width: `${uploadProgress}%` }}
                        />
                      </div>
                      <p className="text-xs text-[#64748B]">
                        Uploading and encrypting with AES-256-GCM... {uploadProgress}%
                      </p>
                    </div>
                  )}
                </form>
              </section>

              {/* Document List / Table */}
              <section className="rounded-xl border border-[#E2E8F0] bg-white shadow-sm overflow-hidden">
                <div className="border-b border-[#E2E8F0] px-6 py-4 flex items-center justify-between">
                  <h2 className="text-base font-semibold text-[#172033]">Encrypted Documents</h2>
                  <span className="text-xs text-[#64748B]">{documents.length} stored</span>
                </div>

                {loadingDocs ? (
                  <div className="p-10 text-center text-sm text-[#64748B]">
                    Loading your encrypted documents...
                  </div>
                ) : documents.length === 0 ? (
                  <div className="p-12 text-center space-y-2">
                    <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-full bg-slate-100 text-[#64748B]">
                      <FolderLockIcon className="h-5 w-5" />
                    </div>
                    <p className="text-sm font-semibold text-[#172033]">No documents in your vault</p>
                    <p className="text-xs text-[#64748B]">
                      Upload a supported file above to encrypt and store it safely.
                    </p>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-sm">
                      <thead className="border-b border-[#E2E8F0] bg-[#F7F9FC] text-xs font-semibold uppercase tracking-wide text-[#64748B]">
                        <tr>
                          <th className="px-6 py-3">Document Name</th>
                          <th className="px-4 py-3">File Type</th>
                          <th className="px-4 py-3">File Size</th>
                          <th className="px-4 py-3">Upload Date</th>
                          <th className="px-4 py-3">Security Status</th>
                          <th className="px-6 py-3 text-right">Actions</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#E2E8F0]">
                        {documents.map((doc) => (
                          <tr key={doc.id} className="hover:bg-slate-50/80 transition">
                            <td className="px-6 py-3.5">
                              <div className="flex items-center gap-3 min-w-[180px]">
                                <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[#2563EB]/10 text-[#2563EB]">
                                  <FileTextIcon className="h-4 w-4" />
                                </span>
                                <span className="font-medium text-[#172033] break-all">
                                  {doc.original_filename}
                                </span>
                              </div>
                            </td>
                            <td className="px-4 py-3.5 whitespace-nowrap">
                              <span className="inline-flex rounded-md border border-[#E2E8F0] bg-[#F7F9FC] px-2 py-0.5 text-xs font-medium text-[#64748B]">
                                {getFileTypeLabel(doc.original_filename, doc.content_type)}
                              </span>
                            </td>
                            <td className="px-4 py-3.5 whitespace-nowrap text-xs text-[#64748B]">
                              {formatBytes(doc.file_size)}
                            </td>
                            <td className="px-4 py-3.5 whitespace-nowrap text-xs text-[#64748B]">
                              {formatDate(doc.created_at)}
                            </td>
                            <td className="px-4 py-3.5 whitespace-nowrap">
                              <span className="inline-flex items-center gap-1.5 rounded-full border border-[#0F9D8A]/25 bg-[#0F9D8A]/10 px-2.5 py-0.5 text-xs font-medium text-[#0F9D8A]">
                                <LockIcon className="h-3 w-3" />
                                <span>Encrypted</span>
                              </span>
                            </td>
                            <td className="px-6 py-3.5 text-right whitespace-nowrap">
                              <div className="inline-flex items-center gap-2">
                                <button
                                  type="button"
                                  disabled={busyDocId === doc.id}
                                  onClick={() => handleDownload(doc)}
                                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2E8F0] bg-white px-3 py-1.5 text-xs font-medium text-[#172033] hover:bg-slate-50 disabled:opacity-50 transition"
                                >
                                  <DownloadIcon className="h-3.5 w-3.5 text-[#2563EB]" />
                                  <span>{busyDocId === doc.id ? 'Decrypting...' : 'Download'}</span>
                                </button>
                                <button
                                  type="button"
                                  disabled={busyDocId === doc.id}
                                  onClick={() => setDeleteTarget(doc)}
                                  className="inline-flex items-center gap-1.5 rounded-lg border border-red-200 bg-white px-3 py-1.5 text-xs font-medium text-[#DC2626] hover:bg-red-50 disabled:opacity-50 transition"
                                >
                                  <TrashIcon className="h-3.5 w-3.5" />
                                  <span>Delete</span>
                                </button>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          ) : (
            /* Security Activity / Audit Log */
            <section className="rounded-xl border border-[#E2E8F0] bg-white shadow-sm overflow-hidden">
              <div className="border-b border-[#E2E8F0] px-6 py-4 flex items-center justify-between">
                <h2 className="text-base font-semibold text-[#172033]">Account Audit Trail</h2>
                <span className="text-xs text-[#64748B]">Latest {auditLogs.length} events</span>
              </div>

              {loadingLogs ? (
                <div className="p-10 text-center text-sm text-[#64748B]">
                  Loading security activity...
                </div>
              ) : auditLogs.length === 0 ? (
                <div className="p-12 text-center space-y-2">
                  <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-full bg-slate-100 text-[#64748B]">
                    <ActivityIcon className="h-5 w-5" />
                  </div>
                  <p className="text-sm font-semibold text-[#172033]">No security events yet</p>
                  <p className="text-xs text-[#64748B]">
                    Authentication, upload, download, and deletion events appear here.
                  </p>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="border-b border-[#E2E8F0] bg-[#F7F9FC] text-xs font-semibold uppercase tracking-wide text-[#64748B]">
                      <tr>
                        <th className="px-6 py-3">Event Type</th>
                        <th className="px-4 py-3">Date &amp; Time</th>
                        <th className="px-4 py-3">Outcome</th>
                        <th className="px-6 py-3">Document &amp; Details</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#E2E8F0]">
                      {auditLogs.map((log) => (
                        <tr key={log.id} className="hover:bg-slate-50/80 transition">
                          <td className="px-6 py-3.5 whitespace-nowrap">
                            <span className="font-medium text-[#172033]">
                              {formatEventTitle(log.event_type)}
                            </span>
                          </td>
                          <td className="px-4 py-3.5 whitespace-nowrap text-xs text-[#64748B]">
                            {formatDate(log.created_at)}
                          </td>
                          <td className="px-4 py-3.5 whitespace-nowrap">
                            <span
                              className={`inline-flex rounded-full border px-2.5 py-0.5 text-xs font-medium ${outcomeBadgeClass(
                                log.outcome,
                              )}`}
                            >
                              {log.outcome}
                            </span>
                          </td>
                          <td className="px-6 py-3.5 text-xs text-[#64748B]">
                            {log.document_id ? (
                              <span className="mr-2 inline-flex rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-[#172033]">
                                Doc #{log.document_id}
                              </span>
                            ) : null}
                            <span>{log.details || '—'}</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}
        </div>
      </main>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        documentName={deleteTarget?.original_filename || ''}
        busy={deleting}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={confirmDelete}
      />
    </div>
  )
}
