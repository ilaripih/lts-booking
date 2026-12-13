import { queryOptions, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { SessionUser, TokenPurpose, TwoFactorStatus } from "../../types/api";
import { api } from "../client";
import { queryKeys } from "../queryKeys";

export interface LoginVariables {
  username: string;
  password: string;
}

export interface LoginTwoFactorVariables {
  challengeToken: string;
  code: string;
  useRecoveryCode?: boolean;
}

export interface ConfirmTwoFactorSetupVariables {
  setupToken: string;
  code: string;
}

export interface ActivateAccountVariables {
  token: string;
  password: string;
}

export interface ForgotPasswordVariables {
  email: string;
  language?: string;
}

export interface ResetPasswordVariables {
  token: string;
  password: string;
}

export function twoFactorStatusQueryOptions(enabled = true) {
  return queryOptions({
    queryKey: queryKeys.twoFactorStatus,
    queryFn: ({ signal }) => api.getTwoFactorStatus(signal),
    enabled,
  });
}

export function useTwoFactorStatusQuery(enabled = true) {
  return useQuery(twoFactorStatusQueryOptions(enabled));
}

export function useBeginTwoFactorSetupMutation() {
  return useMutation({
    mutationFn: (currentPassword: string) => api.beginTwoFactorSetup(currentPassword),
  });
}

export function useConfirmTwoFactorSetupMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ setupToken, code }: ConfirmTwoFactorSetupVariables) =>
      api.confirmTwoFactorSetup(setupToken, code),
    onSuccess: (resp) => {
      queryClient.setQueryData<TwoFactorStatus>(queryKeys.twoFactorStatus, {
        enabled: true,
        enabled_at: new Date().toISOString(),
        recovery_codes_remaining: resp.recovery_codes.length,
      });
      queryClient.setQueryData<SessionUser | null>(queryKeys.session, (prev) =>
        prev ? { ...prev, two_factor_enabled: true } : prev,
      );
    },
  });
}

export function useDisableTwoFactorMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (currentPassword: string) => api.disableTwoFactor(currentPassword),
    onSuccess: () => {
      queryClient.setQueryData<TwoFactorStatus>(queryKeys.twoFactorStatus, {
        enabled: false,
        enabled_at: null,
        recovery_codes_remaining: 0,
      });
      queryClient.setQueryData<SessionUser | null>(queryKeys.session, (prev) =>
        prev ? { ...prev, two_factor_enabled: false } : prev,
      );
    },
  });
}

export function useRegenerateRecoveryCodesMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (currentPassword: string) => api.regenerateRecoveryCodes(currentPassword),
    onSuccess: (resp) => {
      queryClient.setQueryData<TwoFactorStatus>(queryKeys.twoFactorStatus, (prev) => ({
        enabled: true,
        enabled_at: prev?.enabled_at ?? null,
        recovery_codes_remaining: resp.recovery_codes.length,
      }));
    },
  });
}

export function verifyTokenQueryOptions(
  token: string,
  purpose: TokenPurpose,
  enabled = Boolean(token),
) {
  return queryOptions({
    queryKey: queryKeys.verifyToken.check(token, purpose),
    queryFn: ({ signal }) => api.verifyToken(token, purpose, signal),
    enabled: enabled && token.length > 0,
    retry: false,
    staleTime: Infinity,
  });
}

export function useVerifyTokenQuery(
  token: string,
  purpose: TokenPurpose,
  enabled = Boolean(token),
) {
  return useQuery(verifyTokenQueryOptions(token, purpose, enabled));
}

export function useActivateAccountMutation() {
  return useMutation({
    mutationFn: ({ token, password }: ActivateAccountVariables) =>
      api.activateAccount(token, password),
  });
}

export function useForgotPasswordMutation() {
  return useMutation({
    mutationFn: ({ email, language }: ForgotPasswordVariables) =>
      api.forgotPassword(email, language),
  });
}

export function useResetPasswordMutation() {
  return useMutation({
    mutationFn: ({ token, password }: ResetPasswordVariables) => api.resetPassword(token, password),
  });
}

export function useLoginMutation() {
  return useMutation({
    mutationFn: ({ username, password }: LoginVariables) => api.login(username, password),
  });
}

export function useLoginTwoFactorMutation() {
  return useMutation({
    mutationFn: ({ challengeToken, code, useRecoveryCode }: LoginTwoFactorVariables) =>
      api.loginTwoFactor(challengeToken, code, useRecoveryCode),
  });
}
