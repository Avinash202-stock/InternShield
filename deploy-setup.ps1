#!/usr/bin/env pwsh
# deploy-setup.ps1 — Run this ONCE from the project root to initialise the git repo
# and prepare it for GitHub + Render deployment.
#
# Prerequisites:
#   1. Git installed  (https://git-scm.com/download/win)
#   2. GitHub CLI OR a GitHub account to create the remote repo
#
# Usage:
#   cd "c:\Users\SUBHASH KUMAR\OneDrive\Desktop\internshield"
#   .\deploy-setup.ps1 -GitHubUser YOUR_GITHUB_USERNAME

param(
    [Parameter(Mandatory=$true)]
    [string]$GitHubUser,

    [string]$RepoName = "internshield"
)

$ErrorActionPreference = "Stop"

Write-Host "==> Initialising git repository..." -ForegroundColor Cyan
git init
git branch -M main

Write-Host "==> Staging all files..." -ForegroundColor Cyan
git add .

Write-Host "==> Creating first commit..." -ForegroundColor Cyan
git commit -m "feat: initial commit — InternShield v1.0.0

Rule-based fake job / internship email detection.
Flask API + SQLite + vanilla JS web UI.
Includes Render deployment config (render.yaml)."

Write-Host ""
Write-Host "==> Next steps:" -ForegroundColor Green
Write-Host ""
Write-Host "  1. Create the GitHub repo (run this, or do it at github.com/new):" -ForegroundColor Yellow
Write-Host "       gh repo create $GitHubUser/$RepoName --public --source=. --remote=origin --push"
Write-Host ""
Write-Host "     OR if you don't have the GitHub CLI:" -ForegroundColor Yellow
Write-Host "       # Create the repo manually at https://github.com/new (name: $RepoName)"
Write-Host "       git remote add origin https://github.com/$GitHubUser/$RepoName.git"
Write-Host "       git push -u origin main"
Write-Host ""
Write-Host "  2. Deploy on Render (free):" -ForegroundColor Yellow
Write-Host "       https://dashboard.render.com/new/blueprint"
Write-Host "       -> Connect your GitHub account"
Write-Host "       -> Select the '$RepoName' repo"
Write-Host "       -> Render finds render.yaml automatically -> click Apply"
Write-Host ""
Write-Host "  3. Your live URL will be:" -ForegroundColor Yellow
Write-Host "       https://$RepoName.onrender.com"
Write-Host ""
Write-Host "Done! Push new commits to 'main' and Render auto-deploys." -ForegroundColor Green
