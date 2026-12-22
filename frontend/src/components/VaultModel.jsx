import React, { useRef, useEffect } from 'react'
import './vaultModel.css'

// The same floating lock, built from curved surfaces and six-sided cubes.
// Browser perspective and transforms keep it interactive without a GPU context.
const cubes = [
  [13, 37, 4.5],
  [80, 22, 5],
  [85, 55, 3.2],
  [24, 16, 2.8],
  [9, 55, 2.4],
  [73, 65, 2],
  [91, 36, 1.7],
  [68, 8, 1.6],
]

// Tangent panels close the curved edges when the lock rotates edge-on.
function Arc({ angle, count, sweep = 180 }) {
  return Array.from({ length: count }, (_, i) => (
    <i key={i} style={{ '--angle': angle + ((i + 0.5) * sweep) / count + 'deg' }} />
  ))
}

export default function VaultModel() {
  const orbit = useRef(null)
  const frame = useRef(null)
  useEffect(() => () => cancelAnimationFrame(frame.current), [])

  function tilt({ currentTarget, clientX, clientY }) {
    if (currentTarget.parentElement.classList.contains('paused')) return
    cancelAnimationFrame(frame.current)
    frame.current = requestAnimationFrame(() => {
      if (!orbit.current) return
      const box = currentTarget.getBoundingClientRect()
      const yaw = ((clientX - box.left) / box.width - 0.5) * 22
      const pitch = (0.5 - (clientY - box.top) / box.height) * 12
      orbit.current.style.transform = 'rotateX(' + pitch + 'deg) rotateY(' + yaw + 'deg)'
    })
  }
  function reset() {
    cancelAnimationFrame(frame.current)
    orbit.current.style.removeProperty('transform')
  }

  return (
    <div
      className="vault-model"
      role="img"
      aria-label="A revolving lock floating above a glowing ring"
      onPointerMove={tilt}
      onPointerLeave={reset}
      onPointerCancel={reset}
    >
      <div ref={orbit} className="model-orbit">
        <div className="model-deck">
          <span className="dial" />
        </div>
        <div className="model-lock">
          <div className="shackle" />
          <div className="shackle rear" />
          <div className="bow-edge">
            <Arc angle={-90} count={24} />
          </div>
          <div className="bow-edge inner">
            <Arc angle={-90} count={24} />
          </div>
          <div className="bow-leg inner" />
          <div className="bow-leg right inner" />
          <div className="bow-leg" />
          <div className="bow-leg right" />
          <div className="lock-wall" />
          <div className="lock-wall right" />
          <div className="lock-lid" />
          <div className="lock-lid lower" />
          {[0, 90, 180, 270].map((corner) => (
            <div
              className="lock-corner"
              key={corner}
              style={{
                left: corner < 180 ? 'calc(100% - 4.6cqw)' : '4.6cqw',
                top: corner === 0 || corner === 270 ? '4.6cqw' : 'calc(100% - 4.6cqw)',
              }}
            >
              <Arc angle={corner} count={6} sweep={90} />
            </div>
          ))}
          <div className="faceplate rear">
            <span className="keyway" />
          </div>
          <div className="faceplate">
            <span className="keyway" />
            <span className="lights" />
          </div>
        </div>
        {cubes.map(([x, y, size], i) => (
          <div
            key={i}
            className="satellite"
            style={{
              left: x + '%',
              top: y + '%',
              '--size': size + 'cqw',
              '--offset': -1.37 * i + 's',
            }}
          >
            {Array.from({ length: 6 }, (_, side) => (
              <i key={side} />
            ))}
          </div>
        ))}
      </div>
    </div>
  )
}
