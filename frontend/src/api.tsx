// Minimal API client. Every error the server sends looks like
// { detail: { code, message } }, which becomes an ApiError here.

export type Role = 'member' | 'clerk'

export interface Member {
  id: number
  name: string
  email: string
  role: Role
  active: boolean
}

export interface Session {
  token: string
  member: Member
}

// "wrong email or password" -> "Wrong email or password"
function asSentence(message: string): string {
  const text = message.trim()
  return text.charAt(0).toUpperCase() + text.slice(1)
}

export class ApiError extends Error {
  code: string

  constructor(code: string, message: string) {
    super(asSentence(message))
    this.code = code
  }
}

export const NETWORK_MESSAGE = "Can't reach the server. Start the backend, then try again."

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response
  try {
    res = await fetch(path, init)
  } catch {
    throw new ApiError('network', NETWORK_MESSAGE)
  }

  const text = await res.text()
  let body: unknown = null
  try {
    body = text ? JSON.parse(text) : null
  } catch {
    // Not JSON, for example an HTML page from the dev server when the backend is down.
  }

  if (!res.ok) {
    if (body === null) throw new ApiError('network', NETWORK_MESSAGE)
    const detail = (body as { detail?: unknown }).detail
    if (Array.isArray(detail)) throw new ApiError('invalid', 'Check the fields and try again.')
    if (detail && typeof detail === 'object') {
      const { code, message } = detail as { code?: unknown; message?: unknown }
      if (typeof code === 'string' && typeof message === 'string') throw new ApiError(code, message)
    }
    throw new ApiError('error', 'Something went wrong. Try again.')
  }
  if (body === null) throw new ApiError('network', NETWORK_MESSAGE)
  return body as T
}

export function login(email: string, password: string): Promise<Session> {
  return request<Session>('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  })
}

export async function serverIsOnline(): Promise<boolean> {
  try {
    await request<{ status: string }>('/api/health')
    return true
  } catch {
    return false
  }
}

// The session lives in sessionStorage: it ends when the tab closes. Storage can be
// unavailable (private windows, blocked cookies), so every access is guarded.
const SESSION_KEY = 'pv.session'

export function loadSession(): Session | null {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY)
    return raw ? (JSON.parse(raw) as Session) : null
  } catch {
    return null
  }
}

export function saveSession(session: Session): void {
  try {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(session))
  } catch {
    // Not fatal: the user just has to sign in again after a reload.
  }
}

export function clearSession(): void {
  try {
    sessionStorage.removeItem(SESSION_KEY)
  } catch {
    // Nothing to clear.
  }
}
