import React from 'react'
import { Avatar } from 'antd'

// Deterministic, offline avatar: uses Google picture when present, otherwise
// renders the user's initial on a color derived from a hash of their email.
// Same user always gets the same color — "random looking" but stable.

const PALETTE = [
  '#3D7BFD', '#7C3AED', '#DB2777', '#DC2626', '#EA580C',
  '#D97706', '#16A34A', '#0891B2', '#2563EB', '#9333EA',
  '#0D9488', '#65A30D', '#E11D48', '#0EA5E9', '#F59E0B', '#10B981',
]

const hashString = (str = '') => {
  let h = 0
  for (let i = 0; i < str.length; i++) {
    h = (h << 5) - h + str.charCodeAt(i)
    h |= 0
  }
  return Math.abs(h)
}

export const getAvatarColor = (seed = '') => PALETTE[hashString(seed) % PALETTE.length]

export const getInitial = (user = {}) => {
  const src = user.full_name || user.email || user.username || '?'
  const trimmed = String(src).trim()
  return trimmed ? trimmed[0].toUpperCase() : '?'
}

/**
 * Reusable user avatar.
 * Props: user (object with avatar_url/full_name/email/username), size, style
 */
const UserAvatar = ({ user = {}, size = 'default', style = {}, ...rest }) => {
  const seed = user.email || user.username || user.full_name || 'user'

  if (user.avatar_url) {
    return <Avatar src={user.avatar_url} size={size} style={style} {...rest} />
  }

  return (
    <Avatar
      size={size}
      style={{ backgroundColor: getAvatarColor(seed), color: '#fff', fontWeight: 600, ...style }}
      {...rest}
    >
      {getInitial(user)}
    </Avatar>
  )
}

export default UserAvatar
