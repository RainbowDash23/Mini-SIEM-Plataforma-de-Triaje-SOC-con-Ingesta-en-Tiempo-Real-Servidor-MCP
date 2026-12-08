import { useCallback, useEffect, useState } from 'react';
import type { AuthenticatedUser, SocRole } from '@sentinelops/shared';
import { socApiClient } from '../../../shared/api/socApiClient';

export interface SocSessionState {
  user: AuthenticatedUser | null;
  token: string | null;
  loading: boolean;
  error: string | null;
  switchRole: (role: SocRole) => Promise<void>;
  retryAuth: () => Promise<void>;
}

export const useSocSession = (initialRole: SocRole = 'lead'): SocSessionState => {
  const [user, setUser] = useState<AuthenticatedUser | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [selectedRole, setSelectedRole] = useState<SocRole>(initialRole);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const authenticateRole = useCallback(async (role: SocRole) => {
    setLoading(true);
    setError(null);
    try {
      const session = await socApiClient.createDemoSession(role);
      setUser(session.user);
      setToken(session.accessToken);
      setSelectedRole(role);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo autenticar la sesión SOC');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void authenticateRole(initialRole);
  }, [authenticateRole, initialRole]);

  const retryAuth = useCallback(async () => {
    await authenticateRole(selectedRole);
  }, [authenticateRole, selectedRole]);

  return {
    user,
    token,
    loading,
    error,
    switchRole: authenticateRole,
    retryAuth,
  };
};
