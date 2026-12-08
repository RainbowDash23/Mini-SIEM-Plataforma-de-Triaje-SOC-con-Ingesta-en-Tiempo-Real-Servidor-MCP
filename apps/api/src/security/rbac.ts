import { AuthenticatedUser, SocRole } from '@sentinelops/shared';

export type SocPermission =
  | 'alerts:read'
  | 'alerts:update_status'
  | 'incidents:read'
  | 'incidents:note'
  | 'incidents:assign_self'
  | 'incidents:assign_any'
  | 'correlations:read'
  | 'metrics:read'
  | 'playbooks:read'
  | 'rules:read'
  | 'audit:read'
  | 'simulator:trigger'
  | 'admin:status';

const ROLE_PERMISSIONS: Record<SocRole, ReadonlySet<SocPermission>> = {
  analyst: new Set<SocPermission>([
    'alerts:read',
    'alerts:update_status',
    'incidents:read',
    'incidents:note',
    'incidents:assign_self',
    'correlations:read',
    'metrics:read',
    'playbooks:read',
    'rules:read',
    'simulator:trigger',
  ]),
  lead: new Set<SocPermission>([
    'alerts:read',
    'alerts:update_status',
    'incidents:read',
    'incidents:note',
    'incidents:assign_self',
    'incidents:assign_any',
    'correlations:read',
    'metrics:read',
    'playbooks:read',
    'rules:read',
    'audit:read',
    'simulator:trigger',
  ]),
  admin: new Set<SocPermission>([
    'alerts:read',
    'alerts:update_status',
    'incidents:read',
    'incidents:note',
    'incidents:assign_self',
    'incidents:assign_any',
    'correlations:read',
    'metrics:read',
    'playbooks:read',
    'rules:read',
    'audit:read',
    'simulator:trigger',
    'admin:status',
  ]),
};

export const hasPermission = (role: SocRole, permission: SocPermission): boolean => {
  return ROLE_PERMISSIONS[role].has(permission);
};

export const canAssignTarget = (user: AuthenticatedUser, targetAssignee: string): boolean => {
  if (hasPermission(user.role, 'incidents:assign_any')) {
    return true;
  }
  const normalizedTarget = targetAssignee.trim().toLowerCase();
  return (
    hasPermission(user.role, 'incidents:assign_self') &&
    (normalizedTarget === user.username.toLowerCase() ||
      normalizedTarget === user.displayName.toLowerCase())
  );
};
