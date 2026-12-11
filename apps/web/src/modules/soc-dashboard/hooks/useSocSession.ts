import { useCallback, useEffect, useRef, useState } from 'react';
import type { AuthenticatedUser, SocRole } from '@sentinelops/shared';
import { socApiClient } from '../../../shared/api/socApiClient';
import { isAbortError, LatestRequestGuard } from '../../../shared/utils/asyncRequestGuard';

export interface SocSessionState {
  user: AuthenticatedUser | null;
  token: string | null;
  loading: boolean;
  error: string | null;
  switchRole: (role: SocRole) => Promise<void>;
  retryAuth: () => Promise<void>;
}

/**
 * Determines whether a session authentication request is needed for the requested role.
 */
export const shouldAuthenticateRole = (
  currentRole: SocRole | null,
  hasToken: boolean,
  requestedRole: SocRole,
  force = false,
): boolean => {
  if (force || !hasToken) {
    return true;
  }
  return currentRole !== requestedRole;
};

export const useSocSession = (initialRole: SocRole = 'lead'): SocSessionState => {
  const [user, setUser] = useState<AuthenticatedUser | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [selectedRole, setSelectedRole] = useState<SocRole>(initialRole);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [authGuard] = useState(() => new LatestRequestGuard());
  const currentRoleRef = useRef<SocRole | null>(null);
  const hasTokenRef = useRef<boolean>(false);

  const authenticateRole = useCallback(
    async (role: SocRole, force = false) => {
      if (!shouldAuthenticateRole(currentRoleRef.current, hasTokenRef.current, role, force)) {
        return;
      }

      const req = authGuard.next();
      setLoading(true);
      setError(null);
      try {
        const session = await socApiClient.createDemoSession(role, req.signal);
        if (!req.isCurrent()) return;
        currentRoleRef.current = session.user.role;
        hasTokenRef.current = true;
        setUser(session.user);
        setToken(session.accessToken);
        setSelectedRole(role);
      } catch (err) {
        if (isAbortError(err) || !req.isCurrent()) return;
        setError(err instanceof Error ? err.message : 'No se pudo autenticar la sesión SOC');
      } finally {
        if (req.isCurrent()) {
          setLoading(false);
        }
      }
    },
    [authGuard],
  );

  useEffect(() => {
    void authenticateRole(initialRole, true);
    return () => {
      authGuard.abort();
    };
  }, [authenticateRole, authGuard, initialRole]);

  const switchRole = useCallback(
    async (role: SocRole) => {
      await authenticateRole(role, false);
    },
    [authenticateRole],
  );

  const retryAuth = useCallback(async () => {
    await authenticateRole(selectedRole, true);
  }, [authenticateRole, selectedRole]);

  return {
    user,
    token,
    loading,
    error,
    switchRole,
    retryAuth,
  };
};
