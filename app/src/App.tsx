import { CssBaseline, Container, Typography } from "@mui/material";

export function App() {
  return (
    <>
      <CssBaseline />
      <Container maxWidth="md" sx={{ py: 4 }}>
        <Typography variant="h4" component="h1">
          Ajanvaraus
        </Typography>
      </Container>
    </>
  );
}
