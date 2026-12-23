"""Small sequence models with a common scalar head and field-aware metadata fusion."""

import torch
from torch import nn


class FieldTokens(nn.Module):
    def __init__(self, encoder, width):
        super().__init__()
        self.fields = encoder.fields
        self.numeric = set(encoder.stats)
        self.encoders = nn.ModuleList(
            nn.Linear(1, width)
            if name in self.numeric
            else nn.Embedding(len(encoder.vocabs[name]) + 2, width, padding_idx=0)
            for name in self.fields
        )
        self.identity = nn.Parameter(torch.randn(len(self.fields), width) * 0.02)
        self.missing = nn.Parameter(torch.zeros(len(self.fields), width))
        self.width = width

    def forward(self, meta):
        tokens = []
        for i, (name, encoder) in enumerate(zip(self.fields, self.encoders)):
            value = meta[:, i, :-1]
            if name in self.numeric:
                token = encoder(value[:, :1])
            else:
                token = encoder(value.long()).sum(1) / value.ne(0).sum(1, keepdim=True).clamp(min=1)
            mask = meta[:, i, -1:]
            tokens.append(self.identity[i] + token * mask + self.missing[i] * (1 - mask))
        return torch.stack(tokens, dim=1)


class SequenceNet(nn.Module):
    def __init__(self, shape, encoder, name, fusion, width):
        super().__init__()
        length, inputs = shape
        self.name, self.fusion = name, fusion
        if fusion not in {"none", "early", "intermediate", "late", "attention"}:
            raise ValueError("Unknown fusion")
        if fusion != "none":
            if not encoder.fields:
                raise ValueError("Fusion requires prediction-time metadata")
            self.fields = FieldTokens(encoder, width)
        self.input = nn.Linear(inputs + (width if fusion == "early" else 0), width)
        if name in {"lstm", "gru"}:
            self.body = (nn.LSTM if name == "lstm" else nn.GRU)(width, width, batch_first=True)
        elif name == "transformer":
            self.position = nn.Parameter(torch.randn(1, length, width) * 0.02)
            layer = nn.TransformerEncoderLayer(width, 2, width * 2, 0.05, batch_first=True)
            self.body = nn.TransformerEncoder(layer, 1)
        elif name == "tcn":
            self.body = nn.ModuleList([nn.Conv1d(width, width, 3, dilation=d) for d in (1, 2)])
        else:
            raise ValueError("Unknown sequence architecture")
        if fusion == "attention":
            self.attend = nn.MultiheadAttention(width, 2, batch_first=True)
        self.hidden = nn.Linear(width * (2 if fusion == "intermediate" else 1), width)
        self.head = nn.Linear(width, 1)
        if fusion == "late":
            self.final = nn.Linear(1 + width, 1)

    def forward(self, x, meta, weights=False):
        tokens = self.fields(meta) if self.fusion != "none" else None
        ctx = tokens.mean(1) if tokens is not None else None
        if self.fusion == "early":
            x = torch.cat((x, ctx[:, None].expand(-1, x.size(1), -1)), -1)
        h = self.input(x)
        if self.name == "transformer":
            h = self.body(h + self.position)
        elif self.name == "tcn":
            h = h.transpose(1, 2)
            for conv in self.body:
                h = h + conv(nn.functional.pad(h, (2 * conv.dilation[0], 0))).relu()
            h = h.transpose(1, 2)
        else:
            h = self.body(h)[0]
        if self.fusion == "attention":
            context, attention = self.attend(h, tokens, tokens, need_weights=weights)
            if weights:
                return attention
            h = h + context
        h = h[:, -1]
        if self.fusion == "intermediate":
            h = torch.cat((h, ctx), -1)
        out = self.head(self.hidden(h).relu())
        if self.fusion == "late":
            out = self.final(torch.cat((out, ctx), -1))
        return out.flatten()
