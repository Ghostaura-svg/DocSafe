import React, { useState, useMemo, useEffect, useRef } from 'react'
import { prepareVisualizeDocument, commitVisualizeDocument } from '../api/client'
import {
  ArrowRight,
  Box,
  Check,
  ChevronLeft,
  ChevronRight,
  CloudUpload,
  FileText,
  KeyRound,
  LockKeyhole,
  Pause,
  Play,
  RotateCcw,
  SkipForward,
  X,
} from 'lucide-react'
import UploadStatus, { FileCheck } from './UploadStatus'
import ByteGrid from './ByteGrid'

function formatBytes(size) {
  if (size < 1024) return size + ' B'
  return size < 1048576 ? (size / 1024).toFixed(1) + ' KB' : (size / 1048576).toFixed(1) + ' MB'
}

function word(bytes, label) {
  return { values: bytes, label }
}

function matrix(rows, label) {
  return { values: rows.flat(), label }
}

const mixColumnsMatrix = matrix(
  [
    ['02', '03', '01', '01'],
    ['01', '02', '03', '01'],
    ['01', '01', '02', '03'],
    ['03', '01', '01', '02'],
  ],
  'MixColumns matrix',
)

function buildSteps(trace, keys) {
  if (!trace) return []
  const schedule = trace.key_schedule
  if (keys) {
    const x = schedule.first_expansion
    const original = matrix(schedule.round_keys[0].matrix, 'K0 · Original key')
    return [
      {
        title: 'Generate a key',
        group: '16 bytes',
        note: 'This example uses a fresh 128-bit key. The vault uses a separate key for the full file.',
        output: original,
      },
      {
        title: 'Form four words',
        group: 'K0',
        note: 'Read down each column to get W0, W1, W2 and W3.',
        input: original,
        output: word(x.prev_word, 'W3 · Last word'),
      },
      {
        title: 'RotWord',
        group: 'Rotate',
        note: 'Move the first byte to the end of the word.',
        input: word(x.prev_word, 'W3'),
        output: word(x.after_rot_word, 'Rotated word'),
        move: 'rotate',
      },
      {
        title: 'SubWord',
        group: 'Substitute',
        note: 'Replace each byte with its value in the AES substitution table.',
        input: word(x.after_rot_word, 'Rotated word'),
        output: word(x.after_sub_word, 'Substituted word'),
        move: 'flip',
      },
      {
        title: 'Apply Rcon',
        group: 'Rcon',
        note: 'XOR the transformed word with the first round constant.',
        input: word(x.after_sub_word, 'SubWord'),
        operand: word(x.rcon_word, 'Rcon 01'),
        output: word(x.after_rcon_xor, 'Result'),
        move: 'xor',
      },
      {
        title: 'Derive W4',
        group: 'W4',
        note: 'XOR with W0 to generate the first word of K1.',
        input: word(x.after_rcon_xor, 'Result'),
        operand: word(x.base_word, 'W0'),
        output: word(x.result_word, 'W4'),
        move: 'xor',
      },
      ...schedule.following_words.map((w, i) => ({
        title: 'Derive W' + (i + 5),
        group: 'W' + (i + 5),
        note: 'Combine the previous word with the one four positions earlier.',
        input: word(w.left_word, w.left_label),
        operand: word(w.right_word, w.right_label),
        output: word(w.result_word, w.target_word),
        move: 'xor',
      })),
      {
        title: 'Round keys ready',
        group: 'K1–K10',
        note: 'Repeat the expansion for each round. Select a key to inspect its four words.',
        input: original,
        output: matrix(schedule.round_keys[10].matrix, 'K10 · Final key'),
        schedule: true,
      },
    ]
  }
  const p = trace.plaintext_block
  const stream = trace.gcm_stream
  const padding = 16 - p.byte_length
  const state = (bytes, label) =>
    word(
      Array.from({ length: 16 }, (_, i) => bytes[(i % 4) * 4 + Math.floor(i / 4)]),
      label,
    )
  const gcmStart = stream
    ? [
        {
          group: 'Nonce',
          title: 'Generate a nonce',
          note: 'This fresh 12-byte value identifies the demonstration encryption.',
          layout: 'nonce',
          bytes: trace.nonce_hex.toUpperCase().match(/../g),
          length: 12,
        },
        {
          group: 'Counter',
          title: 'Build the first counter',
          note: 'Append 00 00 00 02 to the nonce for the first data block.',
          output: matrix(trace.counter_block_matrix, 'Nonce + counter 2'),
        },
      ]
    : []
  const gcmEnd = stream
    ? [
        {
          group: 'XOR',
          title: 'Combine plaintext and keystream',
          note: 'XOR each file byte with its matching keystream byte. Empty positions are unused.',
          input: state(p.hex_bytes, 'Plaintext'),
          operand: state(stream.keystream_bytes, 'Keystream'),
          output: state(stream.ciphertext_bytes, 'Ciphertext'),
          move: 'xor',
        },
        {
          group: 'Tag',
          title: 'Authenticate the sample',
          note: 'GCM uses the encrypted data and its length to generate this 16-byte tag. The tag is checked during decryption.',
          layout: 'tag',
          bytes: stream.auth_tag_hex.toUpperCase().match(/../g),
          length: 16,
        },
      ]
    : []
  return [
    {
      group: 'Plaintext',
      title: 'Plaintext in file order',
      note: stream
        ? 'GCM uses the first ' + p.byte_length + ' file bytes without padding.'
        : padding
          ? 'The first ' +
            p.byte_length +
            ' file bytes are followed by ' +
            padding +
            ' zero byte' +
            (padding === 1 ? '' : 's') +
            ' to fill 128 bits.'
          : 'The first 16 file bytes fill one 128-bit block.',
      layout: 'plaintext',
      bytes: p.hex_bytes,
      length: p.byte_length,
    },
    ...gcmStart,
    ...(stream
      ? []
      : [
          {
            group: 'Matrix',
            title: 'Build the AES matrix',
            note: 'Fill each column from top to bottom, starting on the left.',
            layout: 'matrix',
            bytes: p.hex_bytes,
            length: p.byte_length,
          },
        ]),
    ...trace.rounds.flatMap((round) =>
      round.steps.map((step, i) => ({
        group: 'R' + round.round,
        title: step.operation,
        round: round.round,
        note:
          step.operation === 'MixColumns'
            ? 'Multiply each input column by the fixed matrix in GF(2⁸).'
            : step.description,
        checkpoint: round.round === 2 && i === round.steps.length - 1,
        input: matrix(step.input_matrix, stream && round.round === 0 ? 'Counter' : 'Input state'),
        operand:
          step.round_key_matrix &&
          matrix(step.round_key_matrix, step.round_key_label + ' · Round key'),
        output: matrix(
          step.output_matrix,
          round.is_final && step.operation === 'AddRoundKey'
            ? stream
              ? 'Keystream'
              : 'Ciphertext'
            : 'Output state',
        ),
        move: { SubBytes: 'flip', ShiftRows: 'shift', MixColumns: 'mix', AddRoundKey: 'xor' }[
          step.operation
        ],
      })),
    ),
    ...gcmEnd,
    {
      group: 'Result',
      title: 'Ciphertext in byte order',
      note: stream
        ? 'The sample ciphertext has exactly as many bytes as the original sample.'
        : 'Read the final matrix down each column, from left to right.',
      layout: 'ciphertext',
      bytes: stream ? stream.ciphertext_bytes : trace.ciphertext_bytes,
      length: stream ? p.byte_length : 16,
      gcm: Boolean(stream),
    },
  ]
}

function displayByte(hex) {
  const value = parseInt(hex, 16)
  if (value === 32) return 'SP'
  if (value === 0) return '\\0'
  if (value >= 33 && value <= 126) return String.fromCharCode(value)
  return '\\x' + hex
}

// Keep the DOM in byte order. CSS places those same bytes down AES columns.
function BlockLayout({ step }) {
  if (step.layout === 'nonce' || step.layout === 'tag')
    return (
      <div className="operation gcm-bytes">
        {step.bytes.map((value, i) => (
          <span key={i} className="block-hex" style={{ animationDelay: i * 25 + 'ms' }}>
            {value}
          </span>
        ))}
      </div>
    )
  const matrixView = step.layout === 'matrix'
  const cipher = step.layout === 'ciphertext'
  const labels = cipher ? ['Hex', 'Character'] : ['Character', 'ASCII / dec', 'Hex']
  return (
    <div className={'block-layout ' + step.layout}>
      <div
        className="block-scroll"
        tabIndex={matrixView ? undefined : 0}
        role="group"
        aria-label={step.title}
      >
        <div className="block-content">
          {!matrixView && (
            <div className="byte-labels">
              {labels.map((label) => (
                <span key={label}>{label}</span>
              ))}
            </div>
          )}
          <div className="block-strip">
            {step.bytes.map((hex, i) => {
              const padding = i >= step.length
              const character = displayByte(hex)
              const column = Math.floor(i / 4)
              const row = i % 4
              const value = parseInt(hex, 16)
              return (
                <div
                  key={i}
                  className={'byte-entry' + (padding ? ' padding-byte' : '')}
                  style={{
                    '--across': i - column - 6,
                    '--down': 1.5 - row,
                    '--index': i,
                  }}
                  title={'Byte ' + (i + 1) + ' · ' + hex + (padding ? ' · Zero padding' : '')}
                >
                  {!matrixView && !cipher && (
                    <>
                      <span className="symbol">{character}</span>
                      <span className="decimal">{value}</span>
                    </>
                  )}
                  <span className="block-hex">{hex}</span>
                  {cipher && <span className="symbol">{character}</span>}
                </div>
              )
            })}
          </div>
        </div>
      </div>
      <p className="byte-note">
        {matrixView ? (
          '4 columns × 4 bytes'
        ) : (
          <>
            SP = space · \0 = null · \xHH = byte without a printable ASCII character
            {step.length < step.bytes.length && ' · Dashed tiles = padding'}
          </>
        )}
      </p>
      {cipher && (
        <p className="vault-note">
          {step.gcm
            ? 'This sample uses its own key and nonce.'
            : 'This is one AES-128 example block.'}{' '}
          The vault saves the full file separately with AES-128-GCM.
        </p>
      )}
    </div>
  )
}

function Stage({ step, trace, speed }) {
  const [roundKey, setRoundKey] = useState(10)
  const key = trace.key_schedule.round_keys[roundKey]
  const mixing = step.move === 'mix'
  const result = step.schedule ? matrix(key.matrix, key.label + ' · Round key') : step.output
  return (
    <div className="viz-stage" style={{ '--time': Math.min(1460, speed * 0.78) + 'ms' }}>
      <div className="viz-heading">
        <h2>
          {step.round != null && <span>Round {step.round} / </span>}
          {step.title}
        </h2>
        <p>{step.note}</p>
      </div>
      {step.layout ? (
        <BlockLayout step={step} />
      ) : (
        <div className={'operation ' + (mixing || step.operand ? 'triple' : '')}>
          {mixing && (
            <>
              <ByteGrid data={mixColumnsMatrix} />
              <b>×</b>
            </>
          )}
          {step.input && <ByteGrid data={step.input} />}
          {step.operand && (
            <>
              <b>⊕</b>
              <ByteGrid data={step.operand} />
            </>
          )}
          {step.input && <b>{mixing || step.operand ? '=' : <ArrowRight />}</b>}
          <ByteGrid
            data={result}
            key={roundKey}
            source={step.input}
            operand={step.operand}
            move={step.move || 'assemble'}
          />
        </div>
      )}
      {step.schedule && (
        <div className="key-strip">
          {trace.key_schedule.round_keys.slice(1).map((k) => (
            <button
              key={k.round}
              aria-pressed={roundKey === k.round}
              onClick={() => setRoundKey(k.round)}
            >
              {k.label}
            </button>
          ))}
          <code>{key.hex.match(/.{8}/g).join(' ')}</code>
        </div>
      )}
    </div>
  )
}

export default function AesVisualizer({
  token,
  policy,
  onDocumentUploaded,
  onNewFile,
  onUnauthorized,
  active,
}) {
  const [mode, setMode] = useState('block')
  const [progress, setProgress] = useState(0)
  const [selectedFile, setSelectedFile] = useState(null)
  const [isDragging, setIsDragging] = useState(false)
  const [preparing, setPreparing] = useState(false)
  const [committing, setCommitting] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [previewId, setPreviewId] = useState(null)
  const [stagedFilename, setStagedFilename] = useState('')
  const [stagedSize, setStagedSize] = useState(0)
  const [trace, setTrace] = useState(null)
  const [savedDoc, setSavedDoc] = useState(null)
  const [stepIndex, setStepIndex] = useState(0)
  const [isPlaying, setIsPlaying] = useState(false)
  const [speedMs, setSpeedMs] = useState(2400)
  const [pausedAtRound2, setPausedAtRound2] = useState(false)
  const fileInputRef = useRef(null)
  const [section, setSection] = useState('keys')
  const [keysReady, setKeysReady] = useState(false)
  const showingKeys = section === 'keys'
  const steps = useMemo(() => buildSteps(trace, showingKeys), [trace, showingKeys])
  const current = steps[stepIndex]
  const player = useRef(null)
  useEffect(() => {
    if (trace && active && window.innerWidth < 821) {
      player.current?.scrollIntoView({ block: 'start' })
    }
  }, [trace, section])
  const atEnd = stepIndex === steps.length - 1
  const groups = steps.filter((s, i) => steps[i - 1]?.group !== s.group)

  function jump(index) {
    setStepIndex(index)
    setIsPlaying(false)
    setPausedAtRound2(false)
  }

  function openSection(next) {
    if (next === section || (next === 'plaintext' && !keysReady)) return
    setSection(next)
    jump(0)
  }

  useEffect(() => {
    if (current?.schedule) setKeysReady(true)
  }, [current])

  useEffect(() => {
    if (!active) setIsPlaying(false)
    if (!isPlaying || !active || !current || atEnd) return
    const timer = setTimeout(() => {
      const next = stepIndex + 1
      setStepIndex(next)
      if (steps[next].checkpoint) setPausedAtRound2(true)
      if (steps[next].checkpoint || next === steps.length - 1) setIsPlaying(false)
    }, speedMs)
    return () => clearTimeout(timer)
  }, [isPlaying, active, stepIndex, current, steps, atEnd, speedMs])
  const maxSizeMb = Math.round((policy?.max_upload_size_bytes || 10 * 1024 * 1024) / (1024 * 1024))

  function selectCandidateFile(file) {
    if (preparing || committing) return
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
    if (policy?.max_upload_size_bytes && file.size > policy.max_upload_size_bytes) {
      setSelectedFile(null)
      setError(`File exceeds the maximum allowed size of ${maxSizeMb} MB.`)
      return
    }
    const dotIndex = file.name.lastIndexOf('.')
    const ext = dotIndex >= 0 ? file.name.slice(dotIndex).toLowerCase() : ''
    if (policy?.allowed_extensions && !policy.allowed_extensions.includes(ext)) {
      setSelectedFile(null)
      setError(`Unsupported file extension "${ext || 'none'}".`)
      return
    }
    setSelectedFile(file)
  }

  async function handlePrepareAnimation(event) {
    event.preventDefault()
    if (!selectedFile) {
      setError('Select a file first to load it into the AES animation.')
      return
    }
    setError('')
    setSuccess('')
    setProgress(0)
    setPreparing(true)
    setIsPlaying(false)
    setPausedAtRound2(false)

    try {
      const result = await prepareVisualizeDocument(
        token,
        selectedFile,
        onUnauthorized,
        mode,
        setProgress,
      )
      if (mode === 'block' ? !result.trace?.ciphertext_bytes : !result.trace?.gcm_stream)
        throw new Error(
          'The block lesson needs the updated server. Restart the backend and try again.',
        )
      setPreviewId(result.preview_id)
      setStagedFilename(result.filename)
      setStagedSize(result.file_size)
      setSection('keys')
      setKeysReady(false)
      setTrace(result.trace)
      setSuccess(
        'Upload complete · ' +
          (mode === 'gcm' ? 'AES-128-GCM' : 'AES-128 block') +
          ' lesson ready. Your file is staged until you save it.',
      )
      setSavedDoc(null)

      setStepIndex(0)
      setSelectedFile(null)
      if (fileInputRef.current) fileInputRef.current.value = ''
    } catch (err) {
      setError(err.message || 'Unable to prepare AES animation.')
    } finally {
      setPreparing(false)
    }
  }

  async function handleCommitCompleteFile() {
    if (!previewId) return
    setError('')
    setSuccess('')
    setCommitting(true)
    try {
      const result = await commitVisualizeDocument(token, previewId, onUnauthorized)
      setSavedDoc(result.document)

      setPreviewId(null)
      onDocumentUploaded(result.document)
    } catch (err) {
      setError(err.message || 'Failed to save complete file.')
    } finally {
      setCommitting(false)
    }
  }

  function startOver() {
    onNewFile()
    jump(0)
    setSection('keys')
    setKeysReady(false)
    setSelectedFile(null)
    setTrace(null)
    setSavedDoc(null)
    setPreviewId(null)

    setError('')
    setSuccess('')
    fileInputRef.current.value = ''
  }

  return (
    <div className="visualizer">
      <div className="stage-nav">
        {trace && <strong>{mode === 'gcm' ? 'AES-128-GCM' : 'AES-128 block'}</strong>}
        <button aria-pressed={showingKeys} onClick={() => openSection('keys')}>
          <KeyRound />
          Round key generation {keysReady && <Check />}
        </button>
        <ChevronRight />
        <button
          aria-pressed={!showingKeys}
          disabled={!keysReady}
          onClick={() => openSection('plaintext')}
        >
          {keysReady ? <Box /> : <LockKeyhole />}Plaintext encryption
        </button>
        {trace && (
          <div className="sample-name">
            <FileText />
            <span title={stagedFilename}>{stagedFilename}</span>
            <small>{formatBytes(stagedSize)}</small>
            <button
              disabled={committing}
              className="icon-button"
              title="Start over with another file"
              aria-label="New file"
              onClick={startOver}
            >
              <X />
            </button>
          </div>
        )}
      </div>
      <input
        ref={fileInputRef}
        hidden
        type="file"
        accept={policy.allowed_extensions.join(',')}
        disabled={preparing}
        onChange={(e) => selectCandidateFile(e.target.files?.[0])}
      />
      {error && (
        <p role="alert" className="message error">
          {error}
        </p>
      )}
      <UploadStatus
        busy={preparing || committing}
        progress={committing ? 100 : progress}
        processing={committing ? 'Saving to vault…' : 'Preparing animation…'}
        message={success}
      />
      {!trace && (
        <>
          <form
            onSubmit={handlePrepareAnimation}
            className={'viz-start panel enter ' + (isDragging ? 'drag' : '')}
            onDragOver={(e) => {
              e.preventDefault()
              setIsDragging(true)
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={(e) => {
              e.preventDefault()
              setIsDragging(false)
              selectCandidateFile(e.dataTransfer.files[0])
            }}
          >
            <div>
              <span className="eyebrow">
                {selectedFile ? <FileCheck /> : <KeyRound />}{' '}
                {selectedFile ? 'File selected' : 'Step 01'}
              </span>
              <h2>{selectedFile ? selectedFile.name : 'Explore AES encryption'}</h2>
              <p>
                {selectedFile
                  ? formatBytes(selectedFile.size)
                  : 'Choose a sample file or drop it here. Generate its round keys, then follow the first block through AES.'}
              </p>
              <div className="inline">
                {selectedFile ? (
                  <>
                    <button className="btn primary" disabled={preparing}>
                      {preparing ? 'Generating…' : 'Generate round keys'}
                      <ArrowRight />
                    </button>
                    <button
                      className="icon-button"
                      disabled={preparing}
                      type="button"
                      aria-label="Remove file"
                      onClick={startOver}
                    >
                      <X />
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    className="btn primary"
                    onClick={() => fileInputRef.current.click()}
                  >
                    <CloudUpload /> Choose a file
                  </button>
                )}
              </div>
              <small>
                Word, Excel, PDF or TXT up to {maxSizeMb} MB. The demo shows the first 16 bytes. Use
                a sample file.
              </small>
            </div>
            <div className="start-art" aria-hidden="true">
              <ByteGrid
                move="assemble"
                data={word('32 88 31 E0 43 5A 31 37 F6 30 98 07 A8 8D A2 34'.split(' '), '')}
              />
            </div>
          </form>
          <fieldset className="lesson-choices" disabled={preparing}>
            <legend>Choose an animation</legend>
            {[
              [
                'block',
                'AES-128 block',
                'Follow a single block through ten rounds. Short inputs use zero padding.',
              ],
              [
                'gcm',
                'AES-128-GCM',
                'Explore the vault’s encryption method with a sample nonce, counter, keystream and tag.',
              ],
            ].map(([id, title, detail]) => (
              <label key={id}>
                <input
                  type="radio"
                  name="lesson"
                  value={id}
                  checked={mode === id}
                  onChange={() => setMode(id)}
                />
                <span>
                  <strong>{title}</strong>
                  <small>{detail}</small>
                </span>
              </label>
            ))}
          </fieldset>
        </>
      )}
      {current && (
        <div ref={player} className="player panel enter">
          <div className="player-top">
            <div className="group-list" aria-label="Jump to step">
              {groups.map((s) => (
                <button
                  key={s.group}
                  disabled={showingKeys && !keysReady && steps.indexOf(s) > stepIndex + 1}
                  aria-pressed={s.group === current.group}
                  onClick={() => jump(steps.indexOf(s))}
                >
                  {s.group}
                </button>
              ))}
            </div>
            <select
              className="step-menu"
              aria-label="Jump to step"
              value={current.group}
              onChange={(e) => jump(steps.findIndex((s) => s.group === e.target.value))}
            >
              {groups.map((s) => (
                <option
                  key={s.group}
                  value={s.group}
                  disabled={showingKeys && !keysReady && steps.indexOf(s) > stepIndex + 1}
                >
                  {s.round == null ? s.group : 'Round ' + s.round}
                </option>
              ))}
            </select>
            <span>
              {stepIndex + 1} / {steps.length}
            </span>
          </div>
          <Stage key={section + stepIndex} step={current} trace={trace} speed={speedMs} />
          <div className="timeline">
            <input
              type="range"
              aria-label="Animation step"
              min="0"
              max={steps.length - 1}
              value={stepIndex}
              onChange={(e) => jump(Number(e.target.value))}
              style={{ '--progress': (stepIndex / (steps.length - 1)) * 100 + '%' }}
            />
          </div>
          <div className="player-actions">
            <div className="inline">
              <button
                aria-label="Restart animation"
                title="Restart"
                className="icon-button"
                onClick={() => jump(0)}
              >
                <RotateCcw />
              </button>
              <select
                value={speedMs}
                onChange={(e) => setSpeedMs(Number(e.target.value))}
                aria-label="Animation speed"
              >
                <option value={4800}>0.5×</option>
                <option value={2400}>1×</option>
                <option value={1600}>1.5×</option>
                <option value={1200}>2×</option>
              </select>
            </div>
            <div className="transport inline">
              <button
                className="icon-button"
                aria-label="Previous"
                disabled={!stepIndex}
                onClick={() => jump(stepIndex - 1)}
              >
                <ChevronLeft />
              </button>
              <button
                className="btn primary"
                onClick={() => {
                  if (atEnd) setStepIndex(0)
                  setPausedAtRound2(false)
                  setIsPlaying(!isPlaying)
                }}
              >
                {isPlaying ? <Pause /> : <Play />}
                {isPlaying ? 'Pause' : atEnd ? 'Replay' : 'Play'}
              </button>
              <button
                className="icon-button"
                aria-label="Next"
                disabled={atEnd}
                onClick={() => jump(stepIndex + 1)}
              >
                <ChevronRight />
              </button>
            </div>
            <div className="player-end">
              {showingKeys && atEnd && (
                <button className="btn outline" onClick={() => openSection('plaintext')}>
                  Continue to plaintext <ArrowRight />
                </button>
              )}
              {!showingKeys && stepIndex < steps.findIndex((s) => s.round === 10) && (
                <button
                  className="skip"
                  onClick={() => jump(steps.findIndex((s) => s.round === 10))}
                >
                  Skip to round 10 <SkipForward />
                </button>
              )}
              {current.layout === 'ciphertext' && !savedDoc && (
                <button
                  className="btn outline"
                  disabled={committing}
                  onClick={handleCommitCompleteFile}
                >
                  <LockKeyhole />
                  {committing ? 'Saving…' : 'Save to vault'}
                </button>
              )}
            </div>
          </div>
          {pausedAtRound2 && <p className="checkpoint">Round 2 complete. Press Play to resume.</p>}
        </div>
      )}
    </div>
  )
}
