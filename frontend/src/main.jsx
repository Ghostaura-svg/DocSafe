import React from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import './styles.css'
import './themes.css'
import { Play, Pause } from 'lucide-react'

function MotionSwitch() {
  const [enabled, setEnabled] = React.useState(() => sessionStorage.getItem('motion') === 'on')
  React.useLayoutEffect(() => {
    document.documentElement.classList.toggle('allow-motion', enabled)
  }, [enabled])
  return (
    <button
      className="motion-switch"
      onClick={() => {
        sessionStorage.setItem('motion', enabled ? 'off' : 'on')
        setEnabled(!enabled)
      }}
    >
      {enabled ? <Pause /> : <Play />}
      {enabled ? 'Reduce motion' : 'Enable animations'}
    </button>
  )
}

createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App />
    <MotionSwitch />
  </React.StrictMode>,
)
