import SiteHeader from './SiteHeader'
import React, { useState } from 'react'
import './welcome.css'
import VaultModel from './VaultModel'
import ByteGrid from './ByteGrid'
import {
  ShieldCheck,
  KeyRound,
  Activity,
  ArrowRight,
  ArrowUpRight,
  CirclePlay,
  LockKeyhole,
  Pause,
  Play,
} from 'lucide-react'

export function Brand({ onClick }) {
  return (
    <button type="button" className="brand" onClick={onClick} aria-label="DocuSafe home">
      <svg width="38" height="42" viewBox="0 0 38 42" fill="none" aria-hidden="true">
        <path d="M19 1 36 7v12c0 10-7 17-17 22C9 36 2 29 2 19V7Z" fill="#000000" />
        <path d="M19 1v40c10-5 17-12 17-22V7Z" fill="#000000" />
        <path d="M19 7 30 11v8c0 6-4 11-11 15-7-4-11-9-11-15v-8Z" fill="#ffffff" />
        <path d="M19 14a4 4 0 0 0-2 7.5L16 27h6l-1-5.5a4 4 0 0 0-2-7.5Z" fill="#000000" />
      </svg>
      DocuSafe
    </button>
  )
}

export function VaultArt() {
  const [paused, setPaused] = useState(false)
  return (
    <div className={'vault-art' + (paused ? ' paused' : '')}>
      <div className="lock-aura" aria-hidden="true" />
      <VaultModel />
      <button
        className="art-control icon-button"
        onClick={() => setPaused(!paused)}
        aria-label={paused ? 'Play animation' : 'Pause animation'}
      >
        {paused ? <Play size={16} /> : <Pause size={16} />}
      </button>
    </div>
  )
}

const features = [
  [KeyRound, 'AES-128-GCM', 'A unique key for every file.'],
  [ShieldCheck, 'Integrity checks', 'Detect changes before download.'],
  [Activity, 'Security activity', 'Review access to your vault.'],
]
const steps = [
  [
    'Choose a document',
    'Upload a Word, Excel, PDF, or text file. DocuSafe checks its type and size before encrypting it.',
  ],
  [
    'Encrypt and store',
    'The server generates a fresh 128-bit key and stores your file as ciphertext. Explore each round in the visualizer with a sample file.',
  ],
  [
    'Retrieve your file',
    'When you download a document, DocuSafe checks ownership and verifies its integrity before returning the original file.',
  ],
]

export default function Welcome({ navigate }) {
  const [step, setStep] = useState(0)
  function jump(id) {
    document.getElementById(id)?.scrollIntoView({ block: 'start' })
  }
  return (
    <div className="welcome" id="overview">
      <div className="landing-scene">
        <SiteHeader>
          <Brand onClick={() => jump('overview')} />
          <button className="btn outline" onClick={() => navigate('login')}>
            Log in <ArrowUpRight />
          </button>
        </SiteHeader>
        <svg
          className="light-trails"
          viewBox="0 0 1600 480"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <defs>
            <linearGradient id="ribbon" x1="0" x2="1" y1="0" y2="0">
              <stop stopColor="currentColor" stopOpacity="0" />
              <stop offset=".48" stopColor="currentColor" stopOpacity=".06" />
              <stop offset=".78" stopColor="currentColor" stopOpacity=".72" />
              <stop offset="1" stopColor="currentColor" stopOpacity=".05" />
            </linearGradient>
            <linearGradient id="thread">
              <stop stopColor="currentColor" stopOpacity="0" />
              <stop offset=".65" stopColor="currentColor" />
              <stop offset=".8" stopColor="white" />
              <stop offset="1" stopColor="currentColor" stopOpacity="0" />
            </linearGradient>
          </defs>
          <path
            d="M0 390 Q640 560 940 363 T1600 192 L1600 345 Q1330 153 995 388 T0 440Z"
            fill="url(#ribbon)"
            opacity=".36"
          />
          <path d="M0 465 C930 400 935 560 1600 35 C1160 530 835 485 0 465Z" fill="url(#ribbon)" />
          <path
            d="M0 465 C930 400 935 560 1600 35"
            stroke="url(#thread)"
            strokeWidth="1.5"
            fill="none"
          />
          {Array.from({ length: 14 }, (_, i) => (
            <path
              key={i}
              d={`M120 480 Q770 ${530 - i * 10} 1030 ${352 + i * 6} T1660 ${170 + i * 13}`}
              fill="none"
              stroke="url(#ribbon)"
              opacity=".42"
            />
          ))}
        </svg>
        <section className="hero wrap">
          <div className="hero-copy">
            <div className="eyebrow">
              <span className="beacon" /> Secure document vault
            </div>
            <h1>
              Your files.
              <br />
              <em>Fortified.</em>
            </h1>
            <p>
              Keep your documents private with AES-128 encryption. See how every byte is protected
              in an interactive AES visualizer.
            </p>
            <div className="actions">
              <button className="btn primary" onClick={() => navigate('register')}>
                Get started <ArrowRight />
              </button>
              <button className="btn watch" onClick={() => jump('guide')}>
                <CirclePlay /> How it works
              </button>
            </div>
          </div>
          <VaultArt />
        </section>
      </div>
      <main className="wrap">
        <section className="features" id="features" aria-label="Vault features">
          {features.map(([Icon, title, detail]) => (
            <article key={title}>
              <div className="tile">
                <Icon />
              </div>
              <div>
                <h3>{title}</h3>
                <p>{detail}</p>
              </div>
            </article>
          ))}
        </section>
        <section className="guide" id="guide">
          <div>
            <span className="eyebrow">
              <LockKeyhole size={17} /> How it works
            </span>
            <h2>From file to vault.</h2>
            {steps.map(([title, detail], i) => (
              <button
                key={title}
                onClick={() => setStep(i)}
                className={step === i ? 'open' : ''}
                aria-expanded={step === i}
              >
                <span>0{i + 1}</span>
                <strong>{title}</strong>
                <ArrowUpRight />
                {step === i && <p className="enter">{detail}</p>}
              </button>
            ))}
          </div>
          <div className="guide-demo">
            <ByteGrid
              key={step}
              move="assemble"
              data={{
                values:
                  step === 1
                    ? '72 8A 5F 4C 01 D0 39 AE 75 B3 8C D1 2A 60 78 F0'.split(' ')
                    : [...'DocuSafe • Vault'],
                label: ['Plaintext', 'Ciphertext', 'Decrypted file'][step] + ' · Example block',
              }}
            />
            <button className="btn outline" onClick={() => navigate('login', 'visualizer')}>
              Open visualizer <ArrowRight />
            </button>
          </div>
        </section>
      </main>
      <footer className="wrap">
        <Brand onClick={() => jump('overview')} />
        <button onClick={() => navigate('login')}>
          Log in <ArrowUpRight size={17} />
        </button>
      </footer>
    </div>
  )
}
