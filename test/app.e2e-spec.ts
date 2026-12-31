import { INestApplication, ValidationPipe } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { Prisma, User } from '@prisma/client';
import * as request from 'supertest';
import { AppModule } from '../src/app.module';
import { PrismaService } from '../src/prisma/prisma.service';

// A small in-memory replacement for the users table,
// so the tests run without a database.
class InMemoryPrisma {
  users: User[] = [];
  user = {
    create: async ({ data }) => {
      if (this.users.some((u) => u.email === data.email)) {
        throw new Prisma.PrismaClientKnownRequestError('Unique constraint', {
          code: 'P2002',
          clientVersion: 'test',
        });
      }
      const user = { id: this.users.length + 1, refreshToken: null, ...data };
      this.users.push(user);
      return user;
    },
    findUnique: async ({ where }) =>
      this.users.find((u) =>
        where.id ? u.id === where.id : u.email === where.email,
      ) ?? null,
    update: async ({ where, data }) =>
      Object.assign(
        this.users.find((u) => u.id === where.id),
        data,
      ),
  };
}

describe('Auth (e2e)', () => {
  const user = { email: 'e2e-user@example.com', password: 'a-long-password' };
  let app: INestApplication;
  const prisma = new InMemoryPrisma();
  const post = (path: string, token?: string) => {
    const req = request(app.getHttpServer()).post(path);
    return token ? req.set('Authorization', `Bearer ${token}`) : req;
  };

  beforeAll(async () => {
    process.env.ACCESS_TOKEN_SECRET = 'access-secret-for-tests';
    process.env.REFRESH_TOKEN_SECRET = 'refresh-secret-for-tests';
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(PrismaService)
      .useValue(prisma)
      .compile();
    app = moduleRef.createNestApplication();
    app.useGlobalPipes(new ValidationPipe({ whitelist: true }));
    await app.init();
  });

  beforeEach(() => {
    prisma.users = [];
  });

  afterAll(() => app.close());

  it('signs up and stores only hashes', async () => {
    const res = await post('/auth/signup').send(user).expect(201);
    const [saved] = prisma.users;
    expect(saved.password).toMatch(/^\$argon2/);
    expect(saved.refreshToken).toMatch(/^\$argon2/);
    expect(saved.refreshToken).not.toBe(res.body.refresh_token);
  });

  it('rejects an email that is already registered', async () => {
    await post('/auth/signup').send(user).expect(201);
    await post('/auth/signup').send(user).expect(403);
  });

  it('rejects an invalid email', () =>
    post('/auth/signup').send({ ...user, email: 'nope' }).expect(400));

  it('rejects a wrong password', async () => {
    await post('/auth/signup').send(user).expect(201);
    await post('/auth/login').send({ ...user, password: 'wrong' }).expect(403);
  });

  it('replaces the refresh token, so the old one stops working', async () => {
    const first = (await post('/auth/signup').send(user)).body.refresh_token;
    const second = (await post('/auth/refresh', first).expect(200)).body
      .refresh_token;
    await post('/auth/refresh', first).expect(403);
    await post('/auth/refresh', second).expect(200);
  });

  it('does not accept an access token as a refresh token', async () => {
    const { access_token } = (await post('/auth/signup').send(user)).body;
    await post('/auth/refresh', access_token).expect(401);
  });

  it('needs an access token to log out, and logging out ends the session', async () => {
    const tokens = (await post('/auth/signup').send(user)).body;
    await post('/auth/logout').expect(401);
    await post('/auth/logout', tokens.access_token).expect(200);
    await post('/auth/refresh', tokens.refresh_token).expect(403);
  });
});
