import { describe, expect, it } from 'vitest';
import { ApiError, jobError } from '../api';
import { fileLabels, planLabels } from './analysisLabels';

const sg = (cidr: string) => `resource "aws_security_group" "web" {\n  ingress {\n    cidr_blocks = ["${cidr}"]\n  }\n}\n`;
const bucket = 'resource "aws_s3_bucket" "logs" {\n}\n';

describe('automatic check names', () => {
  it('names the changed, added and removed resources', () => {
    expect(fileLabels({ 'main.tf': sg('10.0.0.0/8') + bucket }, { 'main.tf': sg('0.0.0.0/0') + bucket }))
      .toEqual({ base: 'main.tf', candidate: 'aws_security_group.web changed' });
    expect(fileLabels({ 'a.tf': bucket }, { 'a.tf': bucket + sg('10.0.0.0/8') }).candidate).toBe('aws_security_group.web added');
    expect(fileLabels({ 'a.tf': bucket + sg('10.0.0.0/8') }, { 'a.tf': bucket }).candidate).toBe('aws_security_group.web removed');
  });
  it('falls back to file names and never exceeds the server limit', () => {
    expect(fileLabels({}, {})).toEqual({ base: 'baseline', candidate: 'candidate' });
    expect(fileLabels({ 'a.tf': bucket }, { 'b.tf': bucket })).toEqual({ base: 'a.tf', candidate: 'b.tf' });
    const long = `resource "aws_s3_bucket" "${'x'.repeat(200)}" {\n}\n`;
    expect(fileLabels({ 'a.tf': bucket }, { 'a.tf': long }).candidate.length).toBeLessThanOrEqual(120);
  });
  it('names plan changes and tolerates unfinished input', () => {
    const plan = { resource_changes: [
      { address: 'aws_s3_bucket.same', change: { actions: ['no-op'] } },
      { address: 'aws_instance.web', change: { actions: ['delete', 'create'] } },
    ] };
    expect(planLabels(JSON.stringify(plan)).candidate).toBe('aws_instance.web changed');
    for (const text of ['', '{', 'null', '{"resource_changes":5}', '{"resource_changes":[null]}']) {
      expect(planLabels(text).candidate).toBe('planned change');
    }
  });
});

it('says which file and line is broken', () => {
  expect(jobError('invalid_analysis_input', { snapshot: 'candidate', line: 12, file: 'main.tf' }))
    .toContain('After file main.tf has a syntax error near line 12.');
  expect(jobError('invalid_analysis_input', { snapshot: 'baseline', line: 50, file: 'main.tf', reason: 'open' }))
    .toContain('Before file main.tf has a syntax error at line 50: the block has no opening {.');
  expect(jobError('invalid_analysis_input', { snapshot: 'candidate', line: 9, file: 'main.tf', reason: 'end' }))
    .toContain('ends too early, at line 9: a closing } or quote is missing.');
  expect(jobError('invalid_analysis_input', null)).toContain('could not analyze this input');
  expect(jobError('github_rate_limited')).toContain('Push a new commit in an hour');
  expect(new ApiError(429, 'github_rate_limited', null).message).toContain('Wait a minute');
  expect(new ApiError(413, 'body_too_large', null).message).toContain('1 MB');
  expect(new ApiError(413, 'body_too_large', null).message).toContain('60 files');
  expect(new ApiError(413, '', null).message).toContain('1 MB');
  expect(new ApiError(413, '', null).message).toContain('60 files');
});
