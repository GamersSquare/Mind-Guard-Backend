import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { JwtModule } from '@nestjs/jwt';
import { AuthService } from './auth.service';
import { AuthController } from './auth.controller';
import { UserMongoModule } from '@common/modules';
import { AuthFactory } from './factory/auth.factory';
import { TitleCasePipe } from '@common/pipes';

@Module({
  imports: [
    UserMongoModule,
    ConfigModule,
    JwtModule.registerAsync({
      imports: [ConfigModule],
      useFactory: (configService: ConfigService) => ({
        secret: configService.get<string>('PATIENT_ACCESS_JWT_SECRET'),
        signOptions: {
          expiresIn: (configService.get<string>('PATIENT_ACCESS_JWT_EXPIRES_IN') ?? '7d') as any,
        },
      }),
      inject: [ConfigService],
    }),
  ],
  controllers: [AuthController],
  providers: [AuthService, AuthFactory, TitleCasePipe],
})
export class AuthModule {}