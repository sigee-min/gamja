module.exports = async (github, context) => {
  const fs = require('fs');
  const path = require('path');
  const marker = '<!-- gamja-ci-metrics -->';
  const reportPath = path.join(process.env.RUNNER_TEMP, 'metrics-report.md');
  const body = fs.readFileSync(reportPath, 'utf8');
  const { owner, repo } = context.repo;
  const issue_number = context.issue.number;

  const isStickyMetricsComment = (c) => {
    if (
      !c ||
      !c.user ||
      c.user.type !== 'Bot' ||
      c.user.login !== 'github-actions[bot]'
    ) {
      return false;
    }
    if (typeof c.body !== 'string') {
      return false;
    }
    return (
      c.body === marker ||
      c.body.startsWith(`${marker}\n`) ||
      c.body.startsWith(`${marker}\r\n`)
    );
  };

  const comments = await github.paginate(
    github.rest.issues.listComments,
    { owner, repo, issue_number, per_page: 100 }
  );
  const existing = comments.find(isStickyMetricsComment);

  if (existing) {
    await github.rest.issues.updateComment({
      owner,
      repo,
      comment_id: existing.id,
      body,
    });
  } else {
    await github.rest.issues.createComment({
      owner,
      repo,
      issue_number,
      body,
    });
  }
}
