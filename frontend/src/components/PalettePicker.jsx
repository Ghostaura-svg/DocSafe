import React, { useState } from 'react'
import { Check } from 'lucide-react'

const palettes = [
  ['default', 'Default'],
  ['forest', 'Forest'],
  ['ocean', 'Ocean'],
  ['mint', 'Mint'],
  ['amber', 'Amber'],
]
const key = (id) => (id == null ? 'docusafe.palette' : 'docusafe.palette.' + id)

// The public screens keep the last active palette. Each account has its own preference.
export function applyPalette(id, choice) {
  const saved = choice ?? localStorage.getItem(key(id))
  const name = palettes.some(([value]) => value === saved) ? saved : 'default'
  document.documentElement.dataset.palette = name
  if (choice) localStorage.setItem(key(id), name)
  if (id != null) localStorage.setItem(key(), name)
}

export default function PalettePicker({ userId }) {
  const [selected, setSelected] = useState(document.documentElement.dataset.palette)
  return (
    <fieldset className="palette-picker">
      <legend>Color palette</legend>
      {palettes.map(([value, label]) => (
        <label key={value}>
          <input
            type="radio"
            name="palette"
            value={value}
            checked={selected === value}
            onChange={() => {
              applyPalette(userId, value)
              setSelected(value)
            }}
          />
          <span data-palette={value} className="swatches" aria-hidden="true">
            <i />
            <i />
            <i />
          </span>
          {label}
          {selected === value && <Check size={18} aria-hidden="true" />}
        </label>
      ))}
      <small>Saved in this browser</small>
    </fieldset>
  )
}
