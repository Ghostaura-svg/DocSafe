import React from 'react'
import './visualizer.css'

// ShiftRows animates the source column of each output byte. RotWord wraps byte 0.
export default function ByteGrid({ data, move, source, operand }) {
  const compact = data.values.length === 4
  return (
    <figure className={'byte-group ' + (move ? 'result' : '')}>
      <div className={'byte-plane ' + (compact ? 'word-plane' : '')} aria-label={data.label}>
        {data.values.map((value, index) => {
          const r = Math.floor(index / 4)
          const c = index % 4
          const origin = move === 'shift' ? (c + r) % 4 : move === 'rotate' ? (c + 1) % 4 : c
          const changesValue = move === 'flip' || move === 'mix' || move === 'xor'
          const before = changesValue ? source?.values[index] : null
          return (
            <div
              key={index}
              className={'byte-space ' + (value == null ? 'unused' : '')}
              style={{
                '--row': r,
                '--dx': origin - c,
                '--order':
                  move === 'mix' ? c * 4 : move === 'shift' ? r * 4 : move === 'rotate' ? 0 : index,
                '--lift': origin < c ? '-32%' : '0%',
              }}
            >
              {operand && value != null && (
                <span className="merging" aria-hidden="true">
                  {operand.values[index]}
                </span>
              )}
              <div className={'byte-tile ' + (move || '')}>
                <span className="face">{value ?? '·'}</span>
                {before != null && (
                  <span aria-hidden="true" className="face previous">
                    {before}
                  </span>
                )}
              </div>
            </div>
          )
        })}
      </div>
      {data.label && <figcaption>{data.label}</figcaption>}
    </figure>
  )
}
