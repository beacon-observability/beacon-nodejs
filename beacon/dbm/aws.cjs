/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

// Run real v3 command middleware with an in-process response. No AWS
// credentials, HTTP requests or live resources are needed.
const {
  DynamoDBClient,
  ListTablesCommand,
} = require('@aws-sdk/client-dynamodb');
const { S3Client, ListBucketsCommand } = require('@aws-sdk/client-s3');

async function send(Client, Command) {
  const client = new Client({ region: 'us-east-1' });
  client.middlewareStack.add(
    () => async () => ({ output: { $metadata: { httpStatusCode: 200 } } }),
    { step: 'initialize', priority: 'high' }
  );
  try {
    await client.send(new Command({}));
  } finally {
    client.destroy();
  }
}

(async () => {
  await send(DynamoDBClient, ListTablesCommand);
  await send(S3Client, ListBucketsCommand);
  console.log(JSON.stringify({ done: true }));
})();
