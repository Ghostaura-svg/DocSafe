import SiteHeader from './SiteHeader'
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  deleteDocument,
  downloadDocument,
  fetchUploadPolicy,
  listAuditLogs,
  listDocuments,
  uploadDocument,
} from '../api/client'
import Profile from './Profile'
import UploadStatus, { FileCheck } from './UploadStatus'
import AesVisualizer from './AesVisualizer'
import ConfirmDialog from './ConfirmDialog'
import {
  Activity,
  ArrowUpRight,
  Blocks,
  Clock3,
  CloudUpload,
  Download,
  Files,
  FileText,
  FolderLock,
  LockKeyhole,
  Search,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react'
import { Brand } from './Welcome'

const FALLBACK_POLICY = {
  max_upload_size_bytes: 10 * 1024 * 1024,
  allowed_extensions: ['.pdf', '.txt', '.doc', '.docx', '.xls', '.xlsx'],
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

function formatEventTitle(eventType) {
  return (eventType || '')
    .toLowerCase()
    .split('_')
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ')
}

export default function VaultDashboard({
  user,
  token,
  onLogout,
  dbStatus,
  initialSection,
  onSession,
}) {
  const [activeNav, setActiveNav] = useState(initialSection)
  const [query, setQuery] = useState('')
  const [documents, setDocuments] = useState([])
  const [auditLogs, setAuditLogs] = useState([])
  const [policy, setPolicy] = useState(FALLBACK_POLICY)
  const [loadingDocs, setLoadingDocs] = useState(true)
  const [loadingLogs, setLoadingLogs] = useState(true)

  const [selectedFile, setSelectedFile] = useState(null)
  const [isDragging, setIsDragging] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [receipt, setReceipt] = useState(null)
  const [recentId, setRecentId] = useState(null)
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
    const encryptedCount = documents.filter((doc) =>
      ['AES-128-GCM', 'AES-256-GCM'].includes(doc.encryption_algorithm),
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
    setReceipt(null)
    if (fileInputRef.current) fileInputRef.current.value = ''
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
    if (uploading) return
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
      showSavedFile(created, 'vault')
      setSelectedFile(null)
      if (fileInputRef.current) {
        fileInputRef.current.value = ''
      }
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
      setReceipt(null)
      if (recentId === deleteTarget.id) setRecentId(null)
      setSuccess(`Deleted "${deletedName}" and removed its encrypted storage file.`)
      await refreshData()
    } catch (err) {
      setError(err.message || 'Delete failed.')
      setDeleteTarget(null)
    } finally {
      setDeleting(false)
    }
  }

  function showSavedFile(doc, source) {
    setQuery('')
    setReceipt({ id: doc.id, name: doc.original_filename, source })
    setDocuments((items) => [doc, ...items.filter((item) => item.id !== doc.id)])
    refreshData()
  }

  useEffect(() => {
    if (!receipt) return
    const timer = setTimeout(() => setReceipt(null), 5000)
    return () => clearTimeout(timer)
  }, [receipt])

  useEffect(() => {
    if (!receipt || activeNav !== receipt.source) return
    const timer = setTimeout(() => {
      setRecentId(receipt.id)
      setActiveNav('documents')
      window.scrollTo({ top: 0, behavior: 'instant' })
    }, 1600)
    return () => clearTimeout(timer)
  }, [receipt, activeNav])

  function switchNav(next) {
    if (next !== activeNav) {
      setRecentId(next === 'documents' ? (receipt?.id ?? null) : null)
      setReceipt(null)
    }
    setActiveNav(next)
    setSuccess('')
    setError('')
    window.scrollTo({ top: 0, behavior: 'instant' })
  }

  const filtered = documents.filter((doc) =>
    doc.original_filename.toLowerCase().includes(query.toLowerCase()),
  )
  const recentIndex = filtered.findIndex((doc) => doc.id === recentId)
  if (recentIndex > 0) filtered.unshift(...filtered.splice(recentIndex, 1))
  const tabs = [
    ['vault', 'Vault', FolderLock],
    ['visualizer', 'AES Visualizer', Blocks],
    ['documents', 'My Documents', Files],
    ['activity', 'Activity', Activity],
  ]
  const tabIndex = tabs.findIndex(([id]) => id === activeNav)
  const displayName = user.full_name?.trim() || user.email
  const [firstName] = displayName.split(/\s+/)
  return (
    <div className="dashboard">
      <SiteHeader dashboard>
        <Brand onClick={() => switchNav('vault')} />

        <div className="profile">
          <span title={user.email}>{firstName}</span>
          <button
            type="button"
            className="avatar"
            title="Profile"
            aria-label="Profile"
            aria-current={activeNav === 'profile' ? 'page' : undefined}
            onClick={() => switchNav('profile')}
          >
            {displayName[0].toUpperCase()}
          </button>
          <button
            type="button"
            className="btn logout-button"
            aria-label="Sign out"
            title="Sign out"
            onClick={onLogout}
          >
            Logout <ArrowUpRight size={18} />
          </button>
        </div>
      </SiteHeader>
      <nav
        className="pill-nav"
        aria-label="Main sections"
        data-inactive={tabIndex < 0}
        style={{ '--tab': Math.max(tabIndex, 0) }}
      >
        {tabs.map(([id, title, Icon]) => (
          <button
            key={id}
            onClick={() => switchNav(id)}
            aria-current={id === activeNav ? 'page' : undefined}
          >
            <Icon />
            {title}
          </button>
        ))}
      </nav>
      {receipt && (
        <div className="save-receipt" role="status">
          <FileCheck />
          <div>
            <strong>File encrypted and saved to your vault</strong>
            <span>{receipt.name}</span>
          </div>
        </div>
      )}
      <main className="wrap app-content">
        <div className="section-title enter" key={activeNav}>
          <h1>
            {['Document vault', 'AES Visualizer', 'My Documents', 'Security activity'][tabIndex] ??
              'My profile'}
          </h1>
          {tabIndex === 1 ? (
            <span className="status">
              <LockKeyhole /> AES-128
            </span>
          ) : (
            <span className={'status ' + (dbStatus === 'offline' ? 'warning' : '')}>
              <i />
              {dbStatus === 'connected'
                ? 'Vault connected'
                : dbStatus === 'offline'
                  ? 'Vault offline'
                  : 'Connecting…'}
            </span>
          )}
        </div>
        {error && (
          <div role="alert" className="message error">
            {error}
          </div>
        )}
        {success && (
          <div role="status" className="message">
            {success}
          </div>
        )}
        {activeNav === 'profile' && (
          <Profile user={user} token={token} onLogout={onLogout} onSession={onSession} />
        )}
        {activeNav === 'vault' && (
          <section className="enter">
            <div className="vault-overview">
              <div className="stats">
                {[
                  [Files, 'Files', summaryStats.total],
                  [ShieldCheck, 'Encrypted', summaryStats.encrypted],
                  [Clock3, 'Last 7 days', summaryStats.recent],
                ].map(([Icon, name, count]) => (
                  <div key={name}>
                    <Icon />
                    <strong>{loadingDocs ? '–' : count}</strong>
                    <span>{name}</span>
                  </div>
                ))}
              </div>
              <form
                onSubmit={handleUpload}
                onDrop={handleDrop}
                onDragOver={(e) => {
                  e.preventDefault()
                  setIsDragging(true)
                }}
                onDragLeave={() => setIsDragging(false)}
                className={'drop-zone ' + (isDragging ? 'drag' : '')}
              >
                <input
                  type="file"
                  ref={fileInputRef}
                  hidden
                  accept={policy.allowed_extensions.join(',')}
                  onChange={(e) => selectCandidateFile(e.target.files?.[0])}
                />
                {selectedFile ? (
                  <FileCheck />
                ) : (
                  <CloudUpload className="upload-cloud" aria-hidden="true" />
                )}
                <div className="file-prompt" role="status">
                  <h3>{selectedFile ? selectedFile.name : 'Upload your file'}</h3>
                  <p>
                    {selectedFile
                      ? (uploading ? 'Uploading' : 'File selected') +
                        ' · ' +
                        formatBytes(selectedFile.size)
                      : 'Drag and drop a file here or browse your device'}
                  </p>
                </div>
                {selectedFile ? (
                  <div className="inline">
                    <button
                      type="button"
                      className="icon-button"
                      aria-label="Remove file"
                      disabled={uploading}
                      onClick={() => {
                        setSelectedFile(null)
                        fileInputRef.current.value = ''
                      }}
                    >
                      <X />
                    </button>
                    <button className="btn primary" disabled={uploading}>
                      <LockKeyhole />
                      {uploading ? 'Saving…' : 'Encrypt & save'}
                    </button>
                  </div>
                ) : (
                  <button
                    className="btn primary"
                    type="button"
                    onClick={() => fileInputRef.current.click()}
                  >
                    Browse files <ArrowUpRight />
                  </button>
                )}
                {!selectedFile && (
                  <small className="upload-formats">
                    Word (.doc, .docx) · Excel (.xls, .xlsx) · PDF · TXT{' '}
                    <span>Up to {maxSizeMb} MB</span>
                  </small>
                )}
              </form>
              <UploadStatus
                busy={uploading}
                progress={uploadProgress}
                processing="Encrypting and saving…"
              />
            </div>
          </section>
        )}
        {activeNav === 'documents' && (
          <section className="documents-view enter">
            <label className="search">
              <Search />
              <input
                type="search"
                aria-label="Search documents"
                value={query}
                placeholder="Search documents"
                onChange={(e) => setQuery(e.target.value)}
              />
            </label>
            <div className="panel">
              <div className="table-heading">
                <h2>Saved files</h2>
                <span>
                  {query ? filtered.length + ' of ' : ''}
                  {documents.length} {documents.length === 1 ? 'file' : 'files'}
                </span>
              </div>
              {loadingDocs && !documents.length ? (
                <p className="empty">Loading documents…</p>
              ) : filtered.length === 0 ? (
                <div className="empty">
                  <FolderLock />
                  <h3>{documents.length ? 'No matching documents' : 'Your vault is empty'}</h3>
                  <p>
                    {documents.length
                      ? 'Try a different file name.'
                      : 'Upload a file in Vault to see it here.'}
                  </p>
                </div>
              ) : (
                <div className="overflow-table">
                  <table>
                    <thead>
                      <tr>
                        <th>Document</th>
                        <th>Size</th>
                        <th>Uploaded</th>
                        <th>Protection</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filtered.map((doc) => (
                        <tr
                          key={doc.id}
                          className={doc.id === recentId ? 'recent-file' : undefined}
                        >
                          <td>
                            <div className="doc-name">
                              <FileText />
                              <div>
                                {doc.original_filename}
                                <small>
                                  {getFileTypeLabel(doc.original_filename, doc.content_type)}
                                </small>
                              </div>
                            </div>
                          </td>
                          <td>{formatBytes(doc.file_size)}</td>
                          <td>{formatDate(doc.created_at)}</td>
                          <td>
                            <span className="tag">
                              <LockKeyhole />
                              {doc.encryption_algorithm}
                            </span>
                          </td>
                          <td>
                            <div className="inline">
                              <button
                                aria-label={'Download ' + doc.original_filename}
                                title="Download"
                                className="icon-button"
                                disabled={busyDocId !== null}
                                onClick={() => handleDownload(doc)}
                              >
                                <Download />
                              </button>
                              <button
                                aria-label={'Delete ' + doc.original_filename}
                                title="Delete"
                                className="icon-button danger"
                                disabled={busyDocId !== null}
                                onClick={() => setDeleteTarget(doc)}
                              >
                                <Trash2 />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </section>
        )}
        <section hidden={activeNav !== 'visualizer'} className="enter">
          <AesVisualizer
            token={token}
            onUnauthorized={onLogout}
            policy={policy}
            onDocumentUploaded={(doc) => showSavedFile(doc, 'visualizer')}
            onNewFile={() => setReceipt(null)}
            active={activeNav === 'visualizer'}
          />
        </section>
        {activeNav === 'activity' && (
          <section className="panel enter">
            <div className="table-heading">
              <h2>Account history</h2>
              <span>Latest {auditLogs.length} events</span>
            </div>
            {loadingLogs || !auditLogs.length ? (
              <div className="empty">{loadingLogs ? 'Loading activity…' : 'No events yet'}</div>
            ) : (
              <div className="overflow-table">
                <table>
                  <thead>
                    <tr>
                      <th>Event</th>
                      <th>Date & time</th>
                      <th>Outcome</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditLogs.map((log) => (
                      <tr key={log.id}>
                        <td>{formatEventTitle(log.event_type)}</td>
                        <td>{formatDate(log.created_at)}</td>
                        <td>
                          <span className={'tag ' + log.outcome}>{log.outcome}</span>
                        </td>
                        <td className="details">
                          {log.document_id && <small>Doc #{log.document_id} · </small>}
                          {log.details || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}
      </main>
      {deleteTarget && (
        <ConfirmDialog
          open
          busy={deleting}
          documentName={deleteTarget?.original_filename || ''}
          onCancel={() => setDeleteTarget(null)}
          onConfirm={confirmDelete}
        />
      )}
    </div>
  )
}
