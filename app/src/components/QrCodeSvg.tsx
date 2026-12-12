import { Box } from "@mui/material";
import { encode } from "uqr";

interface QrCodeSvgProps {
  value: string;
  size?: number;
  label: string;
}

function buildQrPath(matrix: boolean[][]): string {
  const parts: string[] = [];
  for (let y = 0; y < matrix.length; y++) {
    const row = matrix[y];
    if (!row) {
      continue;
    }
    let x = 0;
    while (x < row.length) {
      if (!row[x]) {
        x++;
        continue;
      }
      const start = x;
      while (x < row.length && row[x]) {
        x++;
      }
      const width = x - start;
      parts.push(`M${start} ${y}h${width}v1h-${width}z`);
    }
  }
  return parts.join("");
}

export function QrCodeSvg({ value, size = 200, label }: QrCodeSvgProps) {
  const qr = encode(value, { ecc: "M", border: 2 });
  const pathData = buildQrPath(qr.data);

  return (
    <Box
      sx={{
        display: "inline-flex",
        p: 1,
        bgcolor: "#ffffff",
        borderRadius: 1.5,
        border: "1px solid",
        borderColor: "divider",
      }}
    >
      <svg
        role="img"
        aria-label={label}
        width={size}
        height={size}
        viewBox={`0 0 ${qr.size} ${qr.size}`}
        shapeRendering="crispEdges"
      >
        <rect width={qr.size} height={qr.size} fill="#ffffff" />
        <path d={pathData} fill="#000000" />
      </svg>
    </Box>
  );
}
