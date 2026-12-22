import type * as Cognito from 'amazon-cognito-identity-js'

const env = (import.meta as ImportMeta & { env?: Record<string, string> }).env ?? {}
const poolId = env.VITE_COGNITO_USER_POOL_ID ?? ''
const clientId = env.VITE_COGNITO_CLIENT_ID ?? ''
export const cognitoConfigured = Boolean(poolId && clientId)

let sdkPromise: Promise<typeof Cognito> | undefined
let poolInstance: Cognito.CognitoUserPool | undefined
let activeUser: Cognito.CognitoUser | undefined
const memory = new Map<string, string>()
const memoryStorage: Cognito.ICognitoStorage = {
  setItem: (key, value) => { memory.set(key, value) },
  getItem: key => memory.get(key) ?? null,
  removeItem: key => { memory.delete(key) },
  clear: () => { memory.clear() },
}

function loadSdk() {
  return sdkPromise ??= import('amazon-cognito-identity-js')
}

async function pool() {
  if (!cognitoConfigured) throw new Error('Cognito is not configured for this deployment.')
  if (!poolInstance) {
    const sdk = await loadSdk()
    poolInstance = new sdk.CognitoUserPool({ UserPoolId: poolId, ClientId: clientId, Storage: memoryStorage })
  }
  return poolInstance
}

function sessionToken(session: Cognito.CognitoUserSession) {
  // API Gateway's JWT authorizer validates the ID token audience (`aud`).
  // The access token uses `client_id` instead and is rejected as unauthorized.
  return session.getIdToken().getJwtToken()
}

export async function signIn(username: string, password: string): Promise<string> {
  const sdk = await loadSdk()
  const userPool = await pool()
  return new Promise((resolve, reject) => {
    const user = new sdk.CognitoUser({ Username: username, Pool: userPool, Storage: memoryStorage })
    activeUser = user
    const success = (session: Cognito.CognitoUserSession) => resolve(sessionToken(session))
    user.authenticateUser(new sdk.AuthenticationDetails({ Username: username, Password: password }), {
      // Keep Cognito ID and refresh tokens in this page's memory only.
      onSuccess: success,
      onFailure: reject,
      newPasswordRequired: () => {
        const nextPassword = globalThis.prompt('Cognito requires a permanent password. Enter at least 12 characters including an uppercase letter, lowercase letter, number, and special character:')
        if (!nextPassword) return reject(new Error('Password change cancelled.'))
        if (nextPassword.length < 12 || !/[A-Z]/.test(nextPassword) || !/[a-z]/.test(nextPassword) || !/[0-9]/.test(nextPassword) || !/[^A-Za-z0-9]/.test(nextPassword)) {
          return reject(new Error('New password must be at least 12 characters and include uppercase, lowercase, number, and special character.'))
        }
        user.completeNewPasswordChallenge(nextPassword, {}, { onSuccess: success, onFailure: reject })
      },
    })
  })
}

export async function signUp(username: string, password: string): Promise<void> {
  const sdk = await loadSdk()
  const userPool = await pool()
  await new Promise<void>((resolve, reject) => {
    userPool.signUp(username, password, [new sdk.CognitoUserAttribute({ Name: 'email', Value: username })], [], error => {
      if (error) reject(error)
      else resolve()
    })
  })
}

export async function confirmSignUp(username: string, code: string): Promise<void> {
  const sdk = await loadSdk()
  const userPool = await pool()
  await new Promise<void>((resolve, reject) => {
    const user = new sdk.CognitoUser({ Username: username, Pool: userPool, Storage: memoryStorage })
    user.confirmRegistration(code, true, error => {
      if (error) reject(error)
      else resolve()
    })
  })
}

export async function getApiToken(fallbackToken: string): Promise<string> {
  if (!activeUser) return fallbackToken
  try {
    return await new Promise((resolve, reject) => {
      const callback = ((error: Error | null, session: Cognito.CognitoUserSession | null) => {
        if (error || !session) return reject(error ?? new Error('Cognito session is unavailable.'))
        resolve(sessionToken(session))
      }) as Parameters<Cognito.CognitoUser['getSession']>[0]
      activeUser!.getSession(callback)
    })
  } catch {
    throw new Error('Your Cognito session expired. Sign in again to continue.')
  }
}

export function signOut() {
  activeUser?.signOut()
  activeUser = undefined
  memoryStorage.clear()
}

export function currentSession(): Promise<string | null> {
  return Promise.resolve(null)
}
