import {
  queryOptions,
  useMutation,
  useQuery,
  useQueryClient,
  type QueryKey,
} from "@tanstack/react-query";
import type { CursorPage, SessionUser, UpdateUserPayload, User } from "../../types/api";
import { api } from "../client";
import { queryKeys } from "../queryKeys";

export type UpdateUserPasswordPayload = Parameters<typeof api.updateUserPassword>[0];

export interface UpdateUserDisabledVariables {
  username: string;
  disabled: boolean;
}

export interface UpdateUserLevelVariables {
  username: string;
  level: "user" | "admin";
}

export interface ResendActivationVariables {
  username: string;
  language?: string;
}

export interface SignupVariables {
  username: string;
  email: string;
  language?: string;
}

export interface AdminResetTwoFactorVariables {
  username: string;
  currentPassword: string;
  language?: string;
}

interface OptimisticUserSnapshot {
  previousPages: Array<[QueryKey, CursorPage<User> | undefined]>;
  previousUser: User | undefined;
}

function patchUserInPages(
  queryClient: ReturnType<typeof useQueryClient>,
  username: string,
  patch: Partial<User>,
): void {
  queryClient.setQueriesData<CursorPage<User>>({ queryKey: queryKeys.usersPage.all }, (old) => {
    if (!old) {
      return old;
    }
    let changed = false;
    const nextItems = old.items.map((item) => {
      if (item.username !== username) {
        return item;
      }
      changed = true;
      return { ...item, ...patch };
    });
    return changed ? { ...old, items: nextItems } : old;
  });
}

export function userQueryOptions(username: string, enabled = true) {
  return queryOptions({
    queryKey: queryKeys.user.detail(username),
    queryFn: ({ signal }) => api.getUser(username, signal),
    enabled: enabled && username.length > 0,
  });
}

export function useUserQuery(username: string, enabled = true) {
  return useQuery(userQueryOptions(username, enabled));
}

export function userDetailsQueryOptions(username?: string, enabled = true) {
  return queryOptions({
    queryKey: queryKeys.userDetails.detail(username),
    queryFn: ({ signal }) => api.getUserDetails(username, signal),
    enabled,
  });
}

export function useUserDetailsQuery(username?: string, enabled = true) {
  return useQuery(userDetailsQueryOptions(username, enabled));
}

export function useUpdateUserDisabledMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ username, disabled }: UpdateUserDisabledVariables) =>
      api.updateUserDisabled(username, disabled),
    onMutate: async ({ username, disabled }): Promise<OptimisticUserSnapshot> => {
      await Promise.all([
        queryClient.cancelQueries({ queryKey: queryKeys.usersPage.all }),
        queryClient.cancelQueries({ queryKey: queryKeys.user.detail(username) }),
      ]);

      const previousPages = queryClient.getQueriesData<CursorPage<User>>({
        queryKey: queryKeys.usersPage.all,
      });
      const previousUser = queryClient.getQueryData<User>(queryKeys.user.detail(username));

      patchUserInPages(queryClient, username, { disabled });
      if (previousUser) {
        queryClient.setQueryData<User>(queryKeys.user.detail(username), {
          ...previousUser,
          disabled,
        });
      }

      return { previousPages, previousUser };
    },
    onError: (_err, { username }, context) => {
      if (!context) {
        return;
      }
      for (const [key, data] of context.previousPages) {
        queryClient.setQueryData(key, data);
      }
      if (context.previousUser !== undefined) {
        queryClient.setQueryData(queryKeys.user.detail(username), context.previousUser);
      }
    },
    onSettled: async (_data, _error, { username }) => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.usersPage.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.user.detail(username) }),
      ]);
    },
  });
}

export function useAdminResetTwoFactorMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ username, currentPassword, language }: AdminResetTwoFactorVariables) =>
      api.adminResetTwoFactor(username, currentPassword, language),
    onMutate: async ({ username }): Promise<OptimisticUserSnapshot> => {
      await Promise.all([
        queryClient.cancelQueries({ queryKey: queryKeys.usersPage.all }),
        queryClient.cancelQueries({ queryKey: queryKeys.user.detail(username) }),
      ]);

      const previousPages = queryClient.getQueriesData<CursorPage<User>>({
        queryKey: queryKeys.usersPage.all,
      });
      const previousUser = queryClient.getQueryData<User>(queryKeys.user.detail(username));

      patchUserInPages(queryClient, username, {
        two_factor_enabled: false,
        two_factor_enabled_at: null,
      });
      if (previousUser) {
        queryClient.setQueryData<User>(queryKeys.user.detail(username), {
          ...previousUser,
          two_factor_enabled: false,
          two_factor_enabled_at: null,
        });
      }

      return { previousPages, previousUser };
    },
    onError: (_err, { username }, context) => {
      if (!context) {
        return;
      }
      for (const [key, data] of context.previousPages) {
        queryClient.setQueryData(key, data);
      }
      if (context.previousUser !== undefined) {
        queryClient.setQueryData(queryKeys.user.detail(username), context.previousUser);
      }
    },
    onSettled: async (_data, _error, { username }) => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.usersPage.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.user.detail(username) }),
      ]);
    },
  });
}

export function useUpdateUserLevelMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ username, level }: UpdateUserLevelVariables) =>
      api.updateUserLevel(username, level),
    onSuccess: async (_data, { username, level }) => {
      queryClient.setQueryData<User>(queryKeys.user.detail(username), (prev) =>
        prev ? { ...prev, level } : prev,
      );
      patchUserInPages(queryClient, username, { level });
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.usersPage.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.user.detail(username) }),
      ]);
    },
  });
}

export function useUpdateUserPasswordMutation() {
  return useMutation({
    mutationFn: (payload: UpdateUserPasswordPayload) => api.updateUserPassword(payload),
  });
}

export function useResendActivationMutation() {
  return useMutation({
    mutationFn: ({ username, language }: ResendActivationVariables) =>
      api.resendActivation(username, language),
  });
}

export function useDeleteUserMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (username: string) => api.deleteUser(username),
    onSuccess: async (_data, username) => {
      queryClient.removeQueries({ queryKey: queryKeys.userDetails.detail(username) });
      await Promise.all([
        // Keep the current UserPage detail visible while showing the deletion confirmation.
        queryClient.invalidateQueries({
          queryKey: queryKeys.user.detail(username),
          refetchType: "none",
        }),
        queryClient.invalidateQueries({ queryKey: queryKeys.usersPage.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.bookingsPage.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.bookings.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.statistics.all }),
      ]);
    },
  });
}

export function useSignupMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ username, email, language }: SignupVariables) =>
      api.signup(username, email, language),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.usersPage.all });
    },
  });
}

export function useUpdateUserDataMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (payload: UpdateUserPayload) => api.updateUserData(payload),
    onSuccess: async (_data, payload) => {
      const targetUsername = payload.username;
      const patch = {
        name: payload.name,
        email: payload.email,
        street_address: payload.street_address,
        postal_code: payload.postal_code,
        phone_number: payload.phone_number,
        ...(payload.custom !== undefined ? { custom: payload.custom } : {}),
      };

      if (targetUsername) {
        queryClient.setQueryData<User>(queryKeys.userDetails.detail(targetUsername), (prev) =>
          prev ? { ...prev, ...patch } : prev,
        );
      }

      const cachedSession = queryClient.getQueryData<SessionUser | null>(queryKeys.session);
      if (cachedSession && (!targetUsername || cachedSession.username === targetUsername)) {
        queryClient.setQueryData<SessionUser | null>(queryKeys.session, {
          ...cachedSession,
          name: payload.name,
          email: payload.email,
          street_address: payload.street_address,
          postal_code: payload.postal_code,
          phone_number: payload.phone_number,
        });
      }

      await Promise.all([
        ...(targetUsername
          ? [queryClient.invalidateQueries({ queryKey: queryKeys.user.detail(targetUsername) })]
          : []),
        queryClient.invalidateQueries({ queryKey: queryKeys.usersPage.all }),
      ]);
    },
  });
}

export function useCloseAccountMutation() {
  return useMutation({
    mutationFn: (currentPassword: string) => api.closeAccount(currentPassword),
  });
}
