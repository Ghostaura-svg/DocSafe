import React from 'react'

const stars = Array.from({ length: 32 }, (_, i) => ({
  x: i * 51 + 17 * Math.sin(i * 5),
  y: 10 + ((i * 37) % 77),
  radius: i % 4 === 0 ? 1 : 0.65,
}))

export default function SiteHeader({ children, dashboard = false }) {
  return (
    <header className="site-header">
      <div className="particle-strip" aria-hidden="true">
        <svg viewBox="0 0 1600 96" preserveAspectRatio="xMidYMid slice">
          {stars.map(({ x, y, radius }, i) => (
            <circle
              key={i}
              cx={x}
              cy={y}
              r={radius}
              fill="white"
              style={{ animationDelay: -i * 0.73 + 's' }}
            />
          ))}
        </svg>
      </div>
      <div className={dashboard ? 'wrap app-bar' : 'wrap mast'}>{children}</div>
    </header>
  )
}
