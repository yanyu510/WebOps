---
title: AI Ops assistant
description: Set up a model, troubleshoot from terminal output, and review suggested commands.
---

Open an SSH session in the Web Terminal and select **AI** in the assistant panel. Ask it to explain an error, suggest diagnostic steps, or answer a follow-up question based on terminal output.

## Configure a model

Open the AI settings and select a provider.

| Provider | Setup |
| --- | --- |
| Local Ollama | Run the model on the WebOps control node. The default is `qwen3:1.7b`. Use **1-Click Setup** to install or start Ollama and pull the model as needed. |
| OpenAI-compatible API | Enter a **Base URL** the control node can reach, the **Model** name, and the provider’s **API Key** if required. Select **Save Config**. |

## Ask with terminal context

**Read Terminal** is on by default and attaches recent output from the active pane. With multi-pane sync enabled, it can include output from up to three synced panes. In longer conversations, the assistant summarizes earlier messages so you can keep investigating the same issue.

For example, if a service fails to start, ask “What does this error mean, and which settings should I check first?” If output contains credentials or other sensitive data, turn off **Read Terminal** and paste a redacted excerpt. With an OpenAI-compatible endpoint, questions and any attached context are sent to the configured model service.

## Review and run suggested commands

Copy a command from the reply, or review the command and destination pane before selecting **Run**. **Auto-Exec** is off by default. When enabled, it can send the first runnable command in a reply to the terminal. Commands flagged as high risk are blocked from automatic execution for manual review. If synchronized input is enabled, check which panes are in the sync group.
