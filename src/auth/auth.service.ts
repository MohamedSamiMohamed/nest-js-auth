import { ForbiddenException, Injectable } from '@nestjs/common';
import { PrismaService } from 'src/prisma/prisma.service';
import { AuthDto } from './dto/auth.dto';
import * as argon from 'argon2';
import { Tokens } from './types';
import { JwtService } from '@nestjs/jwt';
import { ConfigService } from '@nestjs/config';
import { Prisma } from '@prisma/client';
import { randomUUID } from 'crypto';

@Injectable()
export class AuthService {
    constructor(private prisma:PrismaService,private jwtService:JwtService,private config:ConfigService){}
    async signup(dto: AuthDto): Promise<Tokens>{
        const hash = await this.hashData(dto.password)
        try{
            const newUser = await this.prisma.user.create({
                data:{
                    email: dto.email,
                    password: hash,
                    firstName: dto.firstName,
                    lastName: dto.lastName
                }
            })
            const tokens = await this.signToken(newUser.id,newUser.email)
            await this.insertRefreshToken(newUser.id,tokens.refresh_token)
            return tokens
        }
        catch(error){
            // P2002: unique constraint failed, so the email is already taken
            if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002'){
                throw new ForbiddenException('Email is already registered')
            }
            throw error
        }
    }

    async login(dto: AuthDto): Promise<Tokens>{
        const user = await this.prisma.user.findUnique({
            where:{
                email: dto.email,
            }
        })

        if(!user) throw new ForbiddenException('Credentials incorrect')
        const pwMatches = await argon.verify(user.password,dto.password)
        
        if(!pwMatches) throw new ForbiddenException('Credentials incorrect')

        const tokens = await this.signToken(user.id,user.email)
        await this.insertRefreshToken(user.id,tokens.refresh_token)
        return tokens
    }

    async refresh(userId:number,refreshToken:string){

        const user = await this.prisma.user.findUnique({
            where:{
                id: userId,
            }
        })
        if(!user || !user.refreshToken) throw new ForbiddenException("Access Denied")
        
        const refreshTokenMatches = await argon.verify(user.refreshToken,refreshToken)
        if(!refreshTokenMatches)
            throw new ForbiddenException('Credentials incorrect')

        const tokens  = await this.signToken(userId,user.email)
        await this.insertRefreshToken(userId,tokens.refresh_token)
        return tokens
        
    }

    async logout(userID: number){
        await this.prisma.user.update({
            where:{
                id: userID
            },
            data:{
                refreshToken: null
            }
        })

        return {
            "message" : "The user has been logged out successfully!"
        }

    }


    async insertRefreshToken(userID:number, refreshToken:string){
        const hash = await this.hashData(refreshToken)
        await this.prisma.user.update({
            where: {
                id: userID
            },
            data: {
                refreshToken: hash
            }
        })
    }

    async hashData(data:string){
        return await argon.hash(data)
    }

    async signToken(userID:number, email:string): Promise<Tokens> {
        const payload = {
            sub: userID,
            email
        }

        const [accessToken,refreshToken] = await Promise.all([
            this.jwtService.signAsync(payload,{
                expiresIn: '15m',
                secret: this.config.get("ACCESS_TOKEN_SECRET")
            })
            ,
            this.jwtService.signAsync(payload,{
                expiresIn: '7d',
                secret: this.config.get("REFRESH_TOKEN_SECRET"),
                // a unique id, so two tokens made in the same second are never equal
                jwtid: randomUUID()
            })
        ])
        

        return {
            access_token: accessToken,
            refresh_token: refreshToken
        }
    }
}
