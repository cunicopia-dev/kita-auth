// kita-auth — frontend session state machine (Nuxt 3 + Pinia + Firebase Auth)
// Pattern file: adapt to your pages. The shape that matters:
//
//   Firebase session -> getIdToken() -> backend sync (/auth/sync) -> store populated
//   Pages/middleware MUST gate on whenReady(), not on currentUser alone, or the
//   first paint redirects signed-in users to /signin.
//
// Sync endpoint contract (your backend):
//   POST /auth/sync  { idToken } -> { user: { id, email, tier, ... } }
// One provisioning path for every provider (Google / Apple / email / OAuth).
import { defineStore } from 'pinia'

export const useAuthStore = defineStore('auth', () => {
  // ---- state ----
  const currentUser = ref<any>(null)        // Firebase user object
  const backendUser = ref<any>(null)        // your backend's user record
  const authInitialized = ref(false)       // first onAuthStateChanged fired
  const userSynced = ref(false)            // syncUserData completed
  const syncInProgress = ref(false)        // lock against concurrent syncs

  // ---- derived ----
  const isAuthenticated = computed(() => !!currentUser.value)
  const isReady = computed(() => authInitialized.value && userSynced.value)

  // ---- readiness gate: await this in middleware / layouts ----
  let _resolveReady: () => void = () => {}
  const _readyPromise = new Promise<void>((res) => { _resolveReady = res })
  const whenReady = () => _readyPromise

  // ---- sync: exchange Firebase ID token for your backend user ----
  async function syncUserData(): Promise<void> {
    if (syncInProgress.value) return
    syncInProgress.value = true
    try {
      const idToken = await currentUser.value?.getIdToken()
      if (!idToken) { userSynced.value = true; return }
      const res = await $fetch('/auth/sync', {
        method: 'POST', body: { idToken },
      })
      backendUser.value = (res as any).user
      // cache shell-render fields so first paint isn't gated on the round-trip
      localStorage.setItem('kita.user_id', backendUser.value.id)
      localStorage.setItem('kita.tier', backendUser.value.tier ?? 'free')
      userSynced.value = true
    } catch (e) {
      console.error('[auth] sync failed', e)
      userSynced.value = true // don't wedge the app; backend calls will 401
    } finally {
      syncInProgress.value = false
      _resolveReady()
    }
  }

  // ---- lifecycle ----
  async function initializeAuth(firebaseAuth: any): Promise<void> {
    const { onAuthStateChanged } = await import('firebase/auth')
    onAuthStateChanged(firebaseAuth, async (user: any) => {
      currentUser.value = user
      authInitialized.value = true
      if (user) await syncUserData()
      else { userSynced.value = true; _resolveReady() }
    })
  }

  // ---- flows (all converge on syncUserData) ----
  async function signInWithGoogle(firebaseAuth: any) {
    const { GoogleAuthProvider, signInWithPopup } = await import('firebase/auth')
    await signInWithPopup(firebaseAuth, new GoogleAuthProvider())
  }
  async function signInWithApple(firebaseAuth: any) {
    const { OAuthProvider, signInWithPopup } = await import('firebase/auth')
    await signInWithPopup(firebaseAuth, new OAuthProvider('apple.com'))
  }
  async function signInWithEmail(firebaseAuth: any, email: string, password: string) {
    const { signInWithEmailAndPassword } = await import('firebase/auth')
    await signInWithEmailAndPassword(firebaseAuth, email, password)
  }
  async function signUp(firebaseAuth: any, email: string, password: string) {
    const { createUserWithEmailAndPassword } = await import('firebase/auth')
    await createUserWithEmailAndPassword(firebaseAuth, email, password)
  }
  async function getApiToken(forceRefresh = false): Promise<string | null> {
    return currentUser.value?.getIdToken(forceRefresh) ?? null
  }
  async function signOut(firebaseAuth: any) {
    const { signOut: fbSignOut } = await import('firebase/auth')
    await fbSignOut(firebaseAuth)
    backendUser.value = null
    localStorage.removeItem('kita.user_id')
    localStorage.removeItem('kita.tier')
  }

  return {
    currentUser, backendUser, authInitialized, userSynced,
    isAuthenticated, isReady, whenReady,
    initializeAuth, syncUserData,
    signInWithGoogle, signInWithApple, signInWithEmail, signUp,
    getApiToken, signOut,
  }
})

// Route gating (Nuxt middleware sketch):
//   - public routes:      no check
//   - guest-allowed:      render for all, personalize if isAuthenticated
//   - authenticated:      await whenReady(); redirect to /signin?next=<path> if !isAuthenticated
//   - email-verified:     authenticated + backendUser.email_verified
