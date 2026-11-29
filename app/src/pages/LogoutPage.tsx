import { Box, CircularProgress } from "@mui/material";
import { useEffect } from "react";
import { useNavigate } from "react-router";
import { useApp } from "../context/AppContext";

export function LogoutPage() {
  const { logout } = useApp();
  const navigate = useNavigate();

  useEffect(() => {
    let active = true;
    async function runLogout() {
      await logout();
      if (active) {
        void navigate("/login", { replace: true });
      }
    }
    void runLogout();
    return () => {
      active = false;
    };
  }, [logout, navigate]);

  return (
    <Box sx={{ display: "flex", justifyContent: "center", py: 8 }}>
      <CircularProgress />
    </Box>
  );
}
