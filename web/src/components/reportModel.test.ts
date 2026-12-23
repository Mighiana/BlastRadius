import { describe, expect, it } from 'vitest';
import { reportSchema } from '../api';
import sshDemo from '../test/ssh-demo.json';
import { changePairs, matchedRecommendation } from './reportModel';

const risky = reportSchema.parse(sshDemo.risky);

describe('report model', () => {
  it('pairs the real SSH fixture CIDR replacement', () => {
    const pairs = changePairs(risky.responsible_changes);
    expect(pairs).toHaveLength(1);
    expect(pairs?.[0]).toMatchObject({
      before: 'cidr_blocks = ["10.0.0.0/24"]',
      after: 'cidr_blocks = ["0.0.0.0/0"]',
    });
  });

  it('pairs each unified-diff hunk independently', () => {
    const changes = [{
      file: 'main.tf',
      diff: [
        '--- a/main.tf',
        '+++ b/main.tf',
        '@@ -1,1 +1,1 @@',
        '-first = "before"',
        '+first = "after"',
        ' context line',
        '@@ -8,1 +8,1 @@',
        '-second = "before"',
        '+second = "after"',
      ].join('\n'),
    }];
    expect(changePairs(changes)).toEqual([
      { file: 'main.tf', before: 'first = "before"', after: 'first = "after"' },
      { file: 'main.tf', before: 'second = "before"', after: 'second = "after"' },
    ]);
  });

  it('rejects removals and additions from different hunks', () => {
    const changes = [{
      file: 'main.tf',
      diff: [
        '--- a/main.tf',
        '+++ b/main.tf',
        '@@ -1,1 +1,0 @@',
        '-removed = "alone"',
        '@@ -8,0 +8,1 @@',
        '+added = "alone"',
      ].join('\n'),
    }];
    expect(changePairs(changes)).toBeNull();
  });

  it('rejects an edit block with unequal removal and addition counts', () => {
    expect(changePairs([{
      file: 'main.tf',
      diff: ['@@ -1,2 +1,1 @@', '-a', '-b', '+c'].join('\n'),
    }])).toBeNull();
  });

  it('recommends the fix for the link that opened the path, even when its resource is not a step on it', () => {
    const base = risky.new_critical_paths[0]!;
    const edge = { ...risky.new_edges[0]!, source: 'INTERNET', target: 'aws_s3_bucket.customer_data', terraform_resource: 'aws_s3_bucket_acl.customer_data' };
    const path = { ...base, nodes: ['INTERNET', 'aws_s3_bucket.customer_data'], labels: ['Internet', 'Customer Data'], edges: [edge] };
    const advice = risky.remediation.recommendations[0]!;
    const report = reportSchema.parse({
      ...risky, new_edges: [edge], new_critical_paths: [path], new_attack_paths: [path],
      remediation: { ...risky.remediation, recommendations: [
        { ...advice, title: 'Optional hardening', resource: 'aws_s3_bucket.customer_data' },
        { ...advice, title: 'Remove public access', resource: 'aws_s3_bucket_acl.customer_data' },
      ] },
    });
    expect(matchedRecommendation(report)?.title).toBe('Remove public access');
  });

  it('skips recommendations for resources that are not on the path', () => {
    const matching = risky.remediation.recommendations[0]!;
    const legacy = { ...matching, resource: 'aws_security_group.legacy' };
    const withAdvice = (recommendations: typeof risky.remediation.recommendations) => ({ ...risky, remediation: { ...risky.remediation, recommendations } });
    expect(matchedRecommendation(withAdvice([legacy, matching]))?.title).toBe('Restrict port 22 (SSH) on aws_security_group.web');
    expect(matchedRecommendation(withAdvice([legacy]))).toBeUndefined();
  });
});
