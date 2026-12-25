import { useEffect, useState } from 'react';
import { ArrowLeft, ShieldCheck, Loader2, Users, ScrollText } from 'lucide-react';
import { toast } from 'sonner';

import { Button } from './ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from './ui/card';
import { Badge } from './ui/badge';
import { Separator } from './ui/separator';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from './ui/select';
import { ThemeToggle } from './ThemeToggle';
import { cn } from './ui/utils';

import {
  adminService,
  HUMAN_ROLES,
  currentRoleFromToken,
  type Role,
  type UserResponse,
} from '../services';

interface AdminUsersPageProps {
  onBack: () => void;
}

function userInitials(username: string): string {
  const t = username.trim();
  if (t.length === 0) return '?';
  const parts = t.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0]![0]! + parts[1]![0]!).toUpperCase();
  }
  return t.slice(0, 2).toUpperCase();
}

/** One outline for badges, role cards, and the role `<Select>` (dark: lighter rim than slate-700). */
const ROLE_CHROME_OUTLINE = 'border-slate-200 dark:border-slate-600';

function roleBadgeClasses(role: Role): string {
  switch (role) {
    case 'owner':
      return cn(
        ROLE_CHROME_OUTLINE,
        'bg-violet-100/95 text-violet-900 dark:bg-violet-950/60 dark:text-violet-300',
      );
    case 'admin':
      return cn(
        ROLE_CHROME_OUTLINE,
        'bg-sky-100/95 text-sky-950 dark:bg-sky-950/60 dark:text-sky-300',
      );
    case 'analyst':
      return cn(
        ROLE_CHROME_OUTLINE,
        'bg-emerald-100/95 text-emerald-950 dark:bg-emerald-950/60 dark:text-emerald-300',
      );
    default:
      return '';
  }
}

/** Comfortable pill sizing for human-read role labels on this page */
const roleBadgeFrame =
  'inline-flex min-h-10 shrink-0 items-center justify-center rounded-md border px-4 py-2 text-base font-semibold capitalize leading-none tracking-wide shadow-sm dark:min-h-9 dark:px-3.5 dark:py-1.5 dark:text-sm dark:font-medium';

const ROLE_HINTS: Record<(typeof HUMAN_ROLES)[number], string> = {
  owner: 'Full tenancy — ownership & billing oversight.',
  admin: 'Operational — manage users & security settings.',
  analyst: 'Read-focused — investigations & dashboards.',
};

export function AdminUsersPage({ onBack }: AdminUsersPageProps) {
  const [users, setUsers] = useState<UserResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [savingId, setSavingId] = useState<number | null>(null);

  const myRole = currentRoleFromToken();

  useEffect(() => {
    let cancelled = false;
    adminService
      .listUsers()
      .then((res) => {
        if (!cancelled) setUsers(res.data);
      })
      .catch((err) => {
        if (err?.response?.status === 403) {
          toast.error('Admin role required');
        } else {
          toast.error('Failed to load users');
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function onRoleChange(user: UserResponse, role: Role) {
    if (user.role === role) return;
    setSavingId(user.id);
    try {
      const res = await adminService.changeRole(user.id, role);
      setUsers((prev) => prev.map((u) => (u.id === user.id ? res.data : u)));
      toast.success(`${user.username} → ${role}`);
    } catch (err: any) {
      const msg = err?.response?.data?.detail ?? 'Role change failed';
      toast.error(typeof msg === 'string' ? msg : 'Role change failed');
    } finally {
      setSavingId(null);
    }
  }

  if (myRole !== 'admin') {
    return (
      <div className="min-h-screen flex items-center justify-center bg-gradient-to-br from-slate-50 via-blue-50 to-indigo-50 p-6 dark:from-slate-900 dark:via-slate-800 dark:to-slate-900">
        <Card className="max-w-md border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
          <CardHeader className="text-center pb-2">
            <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-amber-100 dark:bg-amber-950">
              <ShieldCheck className="h-8 w-8 text-amber-700 dark:text-amber-400" />
            </div>
            <CardTitle className="text-xl sm:text-2xl text-slate-900 dark:text-white">Access denied</CardTitle>
            <CardDescription className="text-[1.0625rem] leading-relaxed dark:text-slate-400">
              You need the <span className="font-mono text-slate-700 dark:text-slate-300">admin</span>{' '}
              role to manage users.
            </CardDescription>
          </CardHeader>
          <Separator className="bg-slate-200 dark:bg-slate-700" />
          <CardContent className="pt-6">
            <Button onClick={onBack} variant="outline" className="w-full">
              <ArrowLeft className="mr-2 h-4 w-4" />
              Back
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 via-blue-50 to-indigo-50 transition-colors duration-300 dark:from-slate-900 dark:via-slate-800 dark:to-slate-900">
      <header className="sticky top-0 z-10 border-b border-slate-200 bg-white/80 shadow-sm backdrop-blur-sm dark:border-slate-700 dark:bg-slate-800/80">
        <div className="mx-auto flex max-w-4xl items-center justify-between gap-4 px-4 py-4 sm:px-6 lg:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <Button variant="ghost" size="icon" onClick={onBack} aria-label="Back to dashboard">
              <ArrowLeft className="h-5 w-5" />
            </Button>
            <div className="min-w-0">
              <h1 className="truncate text-xl font-semibold text-slate-900 dark:text-white sm:text-2xl">
                User &amp; role management
              </h1>
              <p className="hidden text-base text-slate-500 dark:text-slate-400 sm:block">
                Assign human roles • changes are audited
              </p>
            </div>
          </div>
          <ThemeToggle />
        </div>
      </header>

      <main className="mx-auto max-w-4xl px-4 py-8 sm:px-6 lg:px-8">
        <Card className="overflow-hidden border-0 shadow-lg bg-white dark:border dark:border-slate-700 dark:bg-slate-800">
          <CardHeader className="border-b border-slate-200 bg-slate-50/80 pb-6 dark:border-slate-700 dark:bg-slate-900/40">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-start">
              <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-emerald-100 dark:bg-emerald-950">
                <ShieldCheck className="h-7 w-7 text-emerald-700 dark:text-emerald-400" />
              </div>
              <div className="min-w-0 space-y-1">
                <CardTitle className="text-2xl text-slate-900 dark:text-white sm:text-[1.75rem]">
                  Team access
                </CardTitle>
                <CardDescription className="text-base leading-relaxed text-slate-600 dark:text-slate-400 sm:text-[1.0625rem]">
                  Owners, admins, and analysts share the CyberTwin tenancy with different scopes. Each
                  role change is recorded in the privacy audit log.
                </CardDescription>
              </div>
            </div>

            <div className="mt-6 grid gap-3 rounded-xl bg-white/90 p-3 sm:grid-cols-3 dark:bg-slate-800/70 border-none">  
              {HUMAN_ROLES.map((r) => (
                <div
                  key={r}
                  className={cn(
                    'group rounded-xl border px-3 py-3 shadow-sm transition-all duration-150 sm:px-4',
                    'bg-white/70 hover:bg-slate-50 hover:border-slate-300', // لايت مود
                    'dark:bg-slate-950/50 dark:hover:bg-slate-900 dark:hover:border-white/20', // دارك مود
                    ROLE_CHROME_OUTLINE,
                  )}
                >
                  <Badge
                    variant="outline"
                    className={cn(roleBadgeFrame, 'mb-2', roleBadgeClasses(r))}
                  >
                    {r}
                  </Badge>
                  <p
                    className={cn(
                      'text-sm leading-relaxed text-slate-600 dark:text-slate-400',
                      'group-hover:text-slate-900 dark:group-hover:text-white',
                    )}
                  >
                    {ROLE_HINTS[r]}
                  </p>
                </div>
              ))}
            </div>
          </CardHeader>

          <CardContent className="py-8">
            {loading ? (
              <div className="flex flex-col items-center justify-center gap-3 rounded-xl border border-dashed border-slate-200 bg-slate-50/50 py-16 text-muted-foreground dark:border-slate-600 dark:bg-slate-900/30">
                <Loader2 className="h-8 w-8 animate-spin text-sky-600 dark:text-sky-400" />
                <p className="text-base">Loading workspace members…</p>
              </div>
            ) : users.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50/50 px-6 py-12 text-center text-muted-foreground dark:border-slate-600 dark:bg-slate-900/30">
                <Users className="mx-auto mb-3 h-10 w-10 opacity-50" />
                <p className="text-base">No users found.</p>
              </div>
            ) : (
              <div className="space-y-3">
                <div className="mb-1 flex items-center justify-between px-1">
                  <span className="text-sm font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Members
                  </span>
                  <span className="text-sm tabular-nums text-slate-500 dark:text-slate-400">
                    {users.length} {users.length === 1 ? 'user' : 'users'}
                  </span>
                </div>
                {users.map((u) => (
                  <div
                    key={u.id}
                    className="flex flex-col gap-4 rounded-xl border border-slate-200/90 bg-gradient-to-br from-white to-slate-50 p-4 shadow-sm transition-colors hover:border-slate-300 hover:shadow-md sm:flex-row sm:items-center sm:justify-between dark:border-slate-700 dark:from-slate-800 dark:to-slate-900/80 dark:hover:border-slate-600"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-4">
                      <div
                        className="flex h-12 w-12 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-sky-500 to-indigo-600 text-base font-semibold uppercase text-white shadow-inner"
                        aria-hidden
                      >
                        {userInitials(u.username)}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2 gap-y-1">
                          <span className="truncate text-base font-semibold text-slate-900 dark:text-white sm:text-lg">
                            {u.username}
                          </span>
                          <Badge
                            variant="outline"
                            className={cn(roleBadgeFrame, roleBadgeClasses(u.role as Role))}
                          >
                            {u.role}
                          </Badge>
                        </div>
                        <p className="mt-1 truncate text-base text-slate-500 dark:text-slate-400">{u.email}</p>
                      </div>
                    </div>
                    <div className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-slate-100 pt-3 sm:flex-nowrap sm:border-0 sm:pt-0 dark:border-slate-700">
                      {savingId === u.id && (
                        <Loader2 className="h-5 w-5 shrink-0 animate-spin text-muted-foreground" aria-hidden />
                      )}
                      <div className="ms-auto box-border w-[14rem] max-w-full shrink-0">
                        <Select
                          value={u.role}
                          onValueChange={(v) => onRoleChange(u, v as Role)}
                          disabled={savingId === u.id}
                        >
                          <SelectTrigger
                            className={cn(
                              'h-12 min-h-12 w-full justify-between gap-3 bg-white px-4 text-base dark:bg-slate-900',
                              ROLE_CHROME_OUTLINE,
                            )}
                          >
                            <SelectValue placeholder="Role" />
                          </SelectTrigger>
                          <SelectContent
                            position="popper"
                            side="bottom"
                            sideOffset={8}
                            align="end"
                            collisionPadding={12}
                            className={cn(
                              'text-base',
                              'border border-slate-200 bg-white text-slate-900 shadow-lg',
                              'dark:border-slate-600 dark:bg-slate-900 dark:text-white',
                              'min-w-[var(--radix-select-trigger-width)]',
                            )}
                          >
                            {HUMAN_ROLES.map((r) => (
                              <SelectItem
                                key={r}
                                value={r}
                                className={cn(
                                  'capitalize text-base text-slate-900 dark:text-white',
                                  'outline-none transition-colors duration-150',
                                  'focus:bg-slate-100 focus:text-slate-900 data-[highlighted]:bg-slate-100 data-[highlighted]:text-slate-900',
                                  'dark:focus:bg-slate-800 dark:focus:text-white dark:data-[highlighted]:bg-slate-800 dark:data-[highlighted]:text-white',
                                )}
                              >
                                {r}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>

          {!loading && users.length > 0 ? (
            <>
              <Separator className="bg-slate-200 dark:bg-slate-700" />
              <CardFooter className="flex flex-wrap items-center gap-4 bg-slate-50/70 py-5 text-sm text-slate-500 dark:bg-slate-900/35 dark:text-slate-400">
                <span className="inline-flex items-center gap-2 leading-relaxed">
                  <ScrollText className="h-4 w-4 shrink-0" aria-hidden />
                  Role updates are persisted and visible in compliance review.
                </span>
              </CardFooter>
            </>
          ) : null}
        </Card>
      </main>
    </div>
  );
}

export default AdminUsersPage;
