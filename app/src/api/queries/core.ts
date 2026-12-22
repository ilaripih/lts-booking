import {
  queryOptions,
  useMutation,
  useQuery,
  useQueryClient,
  type QueryClient,
} from "@tanstack/react-query";
import type {
  SaveCourtPayload,
  SessionUser,
  Settings,
  SmtpSettings,
  TestSmtpSettingsPayload,
  UpdateSmtpSettingsPayload,
} from "../../types/api";
import { api } from "../client";
import { queryKeys } from "../queryKeys";

export const SETTINGS_STALE_TIME_MS = 5 * 60 * 1000;

export const DEFAULT_SETTINGS: Settings = {
  open_registration: false,
  public_calendar: false,
  groups: [],
  user_details: [],
  help_text: "",
  privacy_policy: {},
  system_name: "",
  primary_color: "",
  secondary_color: "",
  logo_version: "",
};

export type UpdateSettingsPayload = Parameters<typeof api.updateSettings>[0];

export function sessionQueryOptions() {
  return queryOptions({
    queryKey: queryKeys.session,
    queryFn: ({ signal }) => api.getSession(signal),
  });
}

export function settingsQueryOptions() {
  return queryOptions({
    queryKey: queryKeys.settings,
    queryFn: ({ signal }) => api.getSettings(signal),
    staleTime: SETTINGS_STALE_TIME_MS,
  });
}

export function smtpSettingsQueryOptions(enabled = true) {
  return queryOptions({
    queryKey: queryKeys.smtpSettings,
    queryFn: ({ signal }) => api.getSmtpSettings(signal),
    enabled,
  });
}

export function courtsQueryOptions(enabled = true) {
  return queryOptions({
    queryKey: queryKeys.courts,
    queryFn: ({ signal }) => api.getCourts(signal),
    enabled,
  });
}

export function useSessionQuery() {
  return useQuery(sessionQueryOptions());
}

export function useSettingsQuery() {
  return useQuery(settingsQueryOptions());
}

export function useSmtpSettingsQuery(enabled = true) {
  return useQuery(smtpSettingsQueryOptions(enabled));
}

export function useCourtsQuery(enabled = true) {
  return useQuery(courtsQueryOptions(enabled));
}

export function patchSettingsCache(queryClient: QueryClient, patch: Partial<Settings>): void {
  const definedPatch: Partial<Settings> = {};
  if (patch.open_registration !== undefined) {
    definedPatch.open_registration = patch.open_registration;
  }
  if (patch.public_calendar !== undefined) {
    definedPatch.public_calendar = patch.public_calendar;
  }
  if (patch.groups !== undefined) {
    definedPatch.groups = patch.groups;
  }
  if (patch.user_details !== undefined) {
    definedPatch.user_details = patch.user_details;
  }
  if (patch.help_text !== undefined) {
    definedPatch.help_text = patch.help_text;
  }
  if (patch.privacy_policy !== undefined) {
    definedPatch.privacy_policy = patch.privacy_policy;
  }
  if (patch.system_name !== undefined) {
    definedPatch.system_name = patch.system_name;
  }
  if (patch.primary_color !== undefined) {
    definedPatch.primary_color = patch.primary_color;
  }
  if (patch.secondary_color !== undefined) {
    definedPatch.secondary_color = patch.secondary_color;
  }
  if (patch.logo_version !== undefined) {
    definedPatch.logo_version = patch.logo_version;
  }

  const existing = queryClient.getQueryData<Settings>(queryKeys.settings);
  if (existing) {
    queryClient.setQueryData<Settings>(queryKeys.settings, {
      ...existing,
      ...definedPatch,
    });
  } else {
    queryClient.setQueryData<Settings>(queryKeys.settings, {
      ...DEFAULT_SETTINGS,
      ...definedPatch,
    });
    void queryClient.invalidateQueries({ queryKey: queryKeys.settings });
  }
  if (
    patch.public_calendar === false &&
    !queryClient.getQueryData<SessionUser | null>(queryKeys.session)
  ) {
    queryClient.removeQueries({ queryKey: queryKeys.courts });
  }
}

/**
 * Resets the cached session to `null` and removes all user-scoped queries while
 * preserving public app settings so login/signup screens do not refetch them.
 */
export function clearUserScopedQueries(queryClient: QueryClient): void {
  void queryClient.cancelQueries(
    {
      predicate: (query) => query.queryKey[0] !== queryKeys.settings[0],
    },
    { revert: false },
  );
  queryClient.setQueryData<SessionUser | null>(queryKeys.session, null);
  queryClient.removeQueries({
    predicate: (query) =>
      query.queryKey[0] !== queryKeys.session[0] && query.queryKey[0] !== queryKeys.settings[0],
  });
  queryClient.setQueryData<Settings>(queryKeys.settings, (prev) =>
    prev
      ? {
          ...prev,
          user_details: prev.user_details.filter((field) => !field.restricted),
        }
      : prev,
  );
}

export function useUpdateSettingsMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (payload: UpdateSettingsPayload) => api.updateSettings(payload),
    onSuccess: (_data, payload) => {
      patchSettingsCache(queryClient, payload);
    },
  });
}

export function useUpdateSmtpSettingsMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (payload: UpdateSmtpSettingsPayload) => api.updateSmtpSettings(payload),
    onSuccess: (updated) => {
      queryClient.setQueryData<SmtpSettings>(queryKeys.smtpSettings, updated);
    },
  });
}

export function useTestSmtpSettingsMutation() {
  return useMutation({
    mutationFn: (payload?: TestSmtpSettingsPayload) => api.testSmtpSettings(payload),
  });
}

export function useUploadLogoMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (file: File) => api.uploadLogo(file),
    onSuccess: (result) => {
      patchSettingsCache(queryClient, { logo_version: result.logo_version });
    },
  });
}

export function useDeleteLogoMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => api.deleteLogo(),
    onSuccess: () => {
      patchSettingsCache(queryClient, { logo_version: "" });
    },
  });
}

export function useSaveCourtMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (payload: SaveCourtPayload) => api.saveCourt(payload),
    onSuccess: async (_data, payload) => {
      if (payload._id !== "new") {
        await queryClient.invalidateQueries({ queryKey: queryKeys.court.detail(payload._id) });
      }
      await queryClient.invalidateQueries({ queryKey: queryKeys.courts });
    },
  });
}

export function useDeleteCourtMutation() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.deleteCourt(id),
    onSuccess: async (_data, id) => {
      queryClient.removeQueries({ queryKey: queryKeys.court.detail(id) });
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.courts }),
        queryClient.invalidateQueries({ queryKey: queryKeys.courtClosures.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.bookings.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.bookingsPage.all }),
        queryClient.invalidateQueries({ queryKey: queryKeys.statistics.all }),
      ]);
    },
  });
}
